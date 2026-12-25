//! Static web asset serving for the local management UI.
use axum::{http::header, response::Html};

pub(super) async fn index() -> Html<&'static str> {
    Html(include_str!("../../../../web/index.html"))
}

pub(super) async fn app_js() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        concat!(
            include_str!("../../../../web/js/01_state.js"),
            "\n",
            include_str!("../../../../web/js/02_api.js"),
            "\n",
            include_str!("../../../../web/js/03_credentials.js"),
            "\n",
            include_str!("../../../../web/js/04_metrics.js"),
            "\n",
            include_str!("../../../../web/js/05_operations.js"),
            "\n",
            include_str!("../../../../web/js/06_bootstrap.js"),
        ),
    )
}

pub(super) async fn style_css() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        concat!(
            include_str!("../../../../web/css/01_tokens.css"),
            "\n",
            include_str!("../../../../web/css/02_layout.css"),
            "\n",
            include_str!("../../../../web/css/03_components.css"),
            "\n",
            include_str!("../../../../web/css/04_metrics.css"),
        ),
    )
}
