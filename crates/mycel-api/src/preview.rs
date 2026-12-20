//! `mycel pages preview`: a project's build output served locally the way
//! an edge serves its Pages version.
//!
//! Same files as a deploy ([`list_files`]), same path resolution as the
//! edge ([`crate::resolve`]), same `Content-Type`s. Every request is traced
//! ([`Trace`]): what the path resolved to and why. The directory is read
//! again for every request, so a rebuild shows up without a restart.
//!
//! Not here, because only an edge has them: compression, the edge cache,
//! ETags and 304s, header rules, redirect and rewrite rules, and routes to
//! an origin. Answers carry `Cache-Control: no-store`, so the browser never
//! shows an old build.

use std::{
    collections::HashMap,
    convert::Infallible,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::net::TcpListener;

use crate::{
    deploy::list_files,
    negotiate::{markdown_sibling, request_prefers_markdown},
    resolve::{MAX_PATH_LEN, Resolved, encode_path, normalize_path, not_found, resolve},
    types::{HtmlHandling, NotFoundHandling, pages::content_type_of},
};

/// On every answer: the file served (its URL path), or `-` for none.
pub const X_MYCEL_FILE: &str = "x-mycel-file";

/// What to serve.
#[derive(Debug, Clone)]
pub struct Preview {
    /// The build output (`assets.directory`).
    pub dir: PathBuf,
    pub html_handling: HtmlHandling,
    pub not_found_handling: NotFoundHandling,
    /// `assets.markdown_negotiation`.
    pub markdown_negotiation: bool,
}

/// One answered request, for the log.
#[derive(Debug, Clone)]
pub struct Trace {
    pub method: Method,
    /// As requested, with the query.
    pub target: String,
    pub status: StatusCode,
    pub outcome: Outcome,
}

/// How a request was answered.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// A file found for the path itself.
    File {
        path: String,
        content_type: &'static str,
        size: u64,
    },
    /// Another form of a page: redirected to its canonical path.
    Redirect { to: String },
    /// No file for the path; `file` is what `not_found_handling` served
    /// instead (`None`: a plain 404).
    NotFound {
        file: Option<String>,
        handling: NotFoundHandling,
    },
    /// The path has a `.` or `..` segment (400) or is longer than
    /// [`MAX_PATH_LEN`] (414).
    BadPath,
    /// Not GET or HEAD.
    Method,
    /// The directory cannot be read, or holds a file a deploy refuses.
    Error(String),
}

impl fmt::Display for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} ",
            self.method,
            self.target,
            self.status.as_u16()
        )?;
        match &self.outcome {
            Outcome::File {
                path,
                content_type,
                size,
            } => write!(f, "<- {path} ({content_type}, {size} bytes)"),
            Outcome::Redirect { to } => write!(f, "-> {to} (html_handling)"),
            Outcome::NotFound {
                file: Some(file),
                handling,
            } => write!(
                f,
                "<- {file} (no file; not_found_handling {})",
                handling.as_str()
            ),
            Outcome::NotFound {
                file: None,
                handling,
            } => write!(f, "no file (not_found_handling {})", handling.as_str()),
            Outcome::BadPath => f.write_str("bad path"),
            Outcome::Method => f.write_str("only GET and HEAD"),
            Outcome::Error(err) => write!(f, "error: {err}"),
        }
    }
}

/// Serves `preview` on `listener` until the task is dropped; `trace` gets
/// every answered request.
pub async fn serve<F>(listener: TcpListener, preview: Preview, trace: F) -> std::io::Result<()>
where
    F: Fn(&Trace) + Send + Sync + 'static,
{
    let preview = Arc::new(preview);
    let trace = Arc::new(trace);
    loop {
        let (stream, _) = listener.accept().await?;
        let preview = preview.clone();
        let trace = trace.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let preview = preview.clone();
                let trace = trace.clone();
                async move {
                    let (response, record) =
                        answer(&preview, request.method(), request.uri(), request.headers());
                    trace(&record);
                    Ok::<_, Infallible>(response)
                }
            });
            // A broken connection only ends that connection.
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// The answer to one request, and its trace.
pub fn answer(
    preview: &Preview,
    method: &Method,
    uri: &http::Uri,
    request: &http::HeaderMap,
) -> (Response<Full<Bytes>>, Trace) {
    let target = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let done = |response: Response<Full<Bytes>>, outcome| {
        let trace = Trace {
            method: method.clone(),
            target: target.clone(),
            status: response.status(),
            outcome,
        };
        (response, trace)
    };
    if !matches!(*method, Method::GET | Method::HEAD) {
        let mut response = plain(
            StatusCode::METHOD_NOT_ALLOWED,
            "method not allowed\n".into(),
        );
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return done(response, Outcome::Method);
    }
    let files: HashMap<String, PathBuf> = match list_files(&preview.dir) {
        Ok(list) => list.into_iter().collect(),
        Err(err) => {
            let response = plain(StatusCode::INTERNAL_SERVER_ERROR, format!("{err}\n"));
            return done(response, Outcome::Error(err));
        }
    };
    // The edge's path: decoded once, refused with a `.`/`..` segment or
    // when too long (see `normalize_path`).
    if uri.path().len() > MAX_PATH_LEN {
        return done(
            plain(StatusCode::URI_TOO_LONG, "path too long\n".into()),
            Outcome::BadPath,
        );
    }
    let Some(decoded) = normalize_path(uri.path()) else {
        return done(
            plain(StatusCode::BAD_REQUEST, "bad path\n".into()),
            Outcome::BadPath,
        );
    };
    let head = *method == Method::HEAD;
    match resolve(&files, preview.html_handling, &decoded) {
        Some(Resolved::File { path, file }) => {
            // A page asked for as Markdown is answered by its `.md` sibling,
            // as the edge does.
            let sibling = preview
                .markdown_negotiation
                .then(|| markdown_sibling(path))
                .flatten()
                .and_then(|md| {
                    files
                        .get_key_value(&md)
                        .map(|(key, file)| (key.as_str(), file))
                });
            let (path, file, vary) = match sibling {
                Some((md_path, md_file)) => {
                    if request_prefers_markdown(request) {
                        (md_path, md_file, true)
                    } else {
                        (path, file, true)
                    }
                }
                None => (path, file, false),
            };
            let (mut response, outcome) = file_response(StatusCode::OK, path, file, head);
            if vary {
                response
                    .headers_mut()
                    .insert(header::VARY, HeaderValue::from_static("Accept"));
            }
            done(response, outcome)
        }
        Some(Resolved::Redirect(to)) => done(redirect(&to, uri.query()), Outcome::Redirect { to }),
        None => match not_found(&files, preview.not_found_handling, &decoded) {
            Some((file_path, file, status)) => {
                let (response, outcome) = file_response(status, file_path, file, head);
                let outcome = match outcome {
                    Outcome::File { path, .. } => Outcome::NotFound {
                        file: Some(path),
                        handling: preview.not_found_handling,
                    },
                    other => other,
                };
                done(response, outcome)
            }
            None => done(
                plain(StatusCode::NOT_FOUND, "not found\n".into()),
                Outcome::NotFound {
                    file: None,
                    handling: preview.not_found_handling,
                },
            ),
        },
    }
}

fn file_response(
    status: StatusCode,
    url: &str,
    file: &Path,
    head: bool,
) -> (Response<Full<Bytes>>, Outcome) {
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(err) => {
            let err = format!("{}: {err}", file.display());
            return (
                plain(StatusCode::INTERNAL_SERVER_ERROR, format!("{err}\n")),
                Outcome::Error(err),
            );
        }
    };
    let content_type = content_type_of(url, &data);
    let size = data.len() as u64;
    let mut response = Response::new(if head {
        Full::default()
    } else {
        Full::new(Bytes::from(data))
    });
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&encode_path(url)) {
        headers.insert(X_MYCEL_FILE, value);
    }
    (
        response,
        Outcome::File {
            path: url.to_owned(),
            content_type,
            size,
        },
    )
}

fn plain(status: StatusCode, text: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(text)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_MYCEL_FILE, HeaderValue::from_static("-"));
    response
}

/// A 307 to `path` (decoded; encoded here), keeping the query. The edge
/// answers the same redirect with a 308.
fn redirect(path: &str, query: Option<&str>) -> Response<Full<Bytes>> {
    let mut location = encode_path(path);
    if let Some(query) = query {
        location.push('?');
        location.push_str(query);
    }
    let value = match HeaderValue::from_str(&location) {
        Ok(value) if location.starts_with('/') && !location.starts_with("//") => value,
        _ => return plain(StatusCode::NOT_FOUND, "not found\n".into()),
    };
    let mut response = Response::new(Full::default());
    *response.status_mut() = StatusCode::TEMPORARY_REDIRECT;
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, value);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_MYCEL_FILE, HeaderValue::from_static("-"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(files: &[(&str, &str)]) -> (PathBuf, Preview) {
        let dir = std::env::temp_dir().join(format!(
            "mycel-preview-{}-{}",
            std::process::id(),
            files.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for (path, body) in files {
            let file = dir.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, body).unwrap();
        }
        let preview = Preview {
            dir: dir.clone(),
            html_handling: HtmlHandling::AutoTrailingSlash,
            not_found_handling: NotFoundHandling::Page404,
            markdown_negotiation: false,
        };
        (dir, preview)
    }

    fn get(preview: &Preview, target: &str) -> (Response<Full<Bytes>>, Trace) {
        answer(
            preview,
            &Method::GET,
            &target.parse().unwrap(),
            &http::HeaderMap::new(),
        )
    }

    #[test]
    fn answers_like_an_edge_and_traces_why() {
        let (dir, preview) = site(&[
            ("index.html", "home"),
            ("mycel.html", "<h1>mycel</h1>"),
            ("mycel.md", "# Mycel"),
            ("404.html", "gone"),
            (".git/HEAD", "x"),
        ]);

        let (r, t) = get(&preview, "/mycel");
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/mycel.html");
        assert_eq!(
            t.to_string(),
            "GET /mycel 200 <- /mycel.html (text/html; charset=utf-8, 14 bytes)"
        );

        let (r, _) = get(&preview, "/mycel.md");
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/markdown; charset=utf-8"
        );

        let (r, t) = get(&preview, "/mycel.html?x=1");
        assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(r.headers()[header::LOCATION], "/mycel?x=1");
        assert_eq!(
            t.to_string(),
            "GET /mycel.html?x=1 307 -> /mycel (html_handling)"
        );

        let (r, t) = get(&preview, "/nope/deeper");
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/404.html");
        assert!(
            t.to_string()
                .ends_with("<- /404.html (no file; not_found_handling 404-page)")
        );

        // Left out of a deploy, so not served either.
        assert_eq!(
            get(&preview, "/.git/HEAD").0.status(),
            StatusCode::NOT_FOUND
        );

        let (r, t) = answer(
            &preview,
            &Method::POST,
            &"/".parse().unwrap(),
            &http::HeaderMap::new(),
        );
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(matches!(t.outcome, Outcome::Method));

        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The same decoded path as the edge's: for the file, the nearest
    /// 404 page, and the refusals (400, 414).
    #[test]
    fn decodes_the_path_like_an_edge() {
        let (dir, preview) = site(&[
            ("index.html", "home"),
            ("404.html", "gone"),
            ("s/s1.txt", "s1"),
            ("s/404.html", "s gone"),
        ]);

        let (r, _) = get(&preview, "/%73/s1.txt");
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/s/s1.txt");

        for target in ["/s/missing", "/%73/missing"] {
            let (r, _) = get(&preview, target);
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{target}");
            assert_eq!(r.headers()[X_MYCEL_FILE], "/s/404.html", "{target}");
        }

        for target in [
            "/x/%2e%2e/index.html",
            "/s/./s1.txt",
            "/s%2F..%2Findex.html",
        ] {
            let (r, t) = get(&preview, target);
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{target}");
            assert!(matches!(t.outcome, Outcome::BadPath), "{target}");
        }

        let long = format!("/{}", "a".repeat(9 * 1024));
        assert_eq!(get(&preview, &long).0.status(), StatusCode::URI_TOO_LONG);
        let edge = format!("/{}", "a".repeat(crate::resolve::MAX_PATH_LEN - 1));
        assert_eq!(get(&preview, &edge).0.status(), StatusCode::NOT_FOUND);

        std::fs::remove_dir_all(dir).unwrap();
    }
    fn get_accepting(preview: &Preview, target: &str, accept: &str) -> Response<Full<Bytes>> {
        let mut headers = http::HeaderMap::new();
        headers.insert(header::ACCEPT, accept.parse().unwrap());
        answer(preview, &Method::GET, &target.parse().unwrap(), &headers).0
    }

    #[test]
    fn markdown_negotiation_like_an_edge() {
        let (dir, mut preview) = site(&[
            ("index.html", "home"),
            ("index.md", "# Home"),
            ("mycel.html", "<h1>mycel</h1>"),
            ("mycel.md", "# Mycel"),
            ("plain.html", "<p>no md</p>"),
            ("404.html", "gone"),
            ("404.md", "# gone"),
        ]);
        let md = "text/markdown, text/html;q=0.9";

        // Off: the Accept header changes nothing, and no Vary.
        let r = get_accepting(&preview, "/mycel", md);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/mycel.html");
        assert!(r.headers().get(header::VARY).is_none());

        preview.markdown_negotiation = true;
        let r = get_accepting(&preview, "/mycel", md);
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/mycel.md");
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/markdown; charset=utf-8"
        );
        assert_eq!(r.headers()[header::VARY], "Accept");
        // The root page.
        let r = get_accepting(&preview, "/", md);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/index.md");

        // HTML clients get the page, with Vary.
        for accept in ["*/*", "text/html, text/markdown;q=0.1", "text/markdown;q=0"] {
            let r = get_accepting(&preview, "/mycel", accept);
            assert_eq!(r.headers()[X_MYCEL_FILE], "/mycel.html", "{accept}");
            assert_eq!(r.headers()[header::VARY], "Accept", "{accept}");
        }
        assert_eq!(
            get(&preview, "/mycel").0.headers()[X_MYCEL_FILE],
            "/mycel.html"
        );

        // A page without `.md`: the page, nothing varies.
        let r = get_accepting(&preview, "/plain", md);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/plain.html");
        assert!(r.headers().get(header::VARY).is_none());

        // The `.md` URL itself is not negotiated.
        let r = get_accepting(&preview, "/mycel.md", "text/html");
        assert_eq!(r.headers()[X_MYCEL_FILE], "/mycel.md");
        assert!(r.headers().get(header::VARY).is_none());

        // Redirects and the 404 page are unchanged.
        let r = get_accepting(&preview, "/mycel.html", md);
        assert_eq!(r.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(r.headers().get(header::VARY).is_none());
        let r = get_accepting(&preview, "/nope", md);
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(r.headers()[X_MYCEL_FILE], "/404.html");
        assert!(r.headers().get(header::VARY).is_none());

        // HEAD: the Markdown headers, no body.
        let mut headers = http::HeaderMap::new();
        headers.insert(header::ACCEPT, md.parse().unwrap());
        let (r, _) = answer(
            &preview,
            &Method::HEAD,
            &"/mycel".parse().unwrap(),
            &headers,
        );
        assert_eq!(r.headers()[X_MYCEL_FILE], "/mycel.md");
        assert_eq!(r.headers()[header::CONTENT_LENGTH], "7");

        std::fs::remove_dir_all(dir).unwrap();
    }
}
