//! Zero-build native ES Module and CSS static asset serving via static `include_str!` whitelist.
//! Zero filesystem reads and zero path traversal surface.
use axum::{
    extract::Path,
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
};

pub(super) async fn index() -> Html<&'static str> {
    Html(include_str!("../../../../web/index.html"))
}

pub(super) async fn css(Path(name): Path<String>) -> Response {
    let body: Option<&'static str> = match name.as_str() {
        "tokens.css" => Some(include_str!("../../../../web/css/tokens.css")),
        "layout.css" => Some(include_str!("../../../../web/css/layout.css")),
        "components.css" => Some(include_str!("../../../../web/css/components.css")),
        "panels.css" => Some(include_str!("../../../../web/css/panels.css")),
        "viz.css" => Some(include_str!("../../../../web/css/viz.css")),
        _ => None,
    };
    match body {
        Some(content) => {
            ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], content).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) async fn js(Path(name): Path<String>) -> Response {
    let body: Option<&'static str> = match name.as_str() {
        "app.js" => Some(include_str!("../../../../web/js/app.js")),
        "i18n.js" => Some(include_str!("../../../../web/js/i18n.js")),
        "state.js" => Some(include_str!("../../../../web/js/state.js")),
        "dom.js" => Some(include_str!("../../../../web/js/dom.js")),
        "icons.js" => Some(include_str!("../../../../web/js/icons.js")),
        "api.js" => Some(include_str!("../../../../web/js/api.js")),
        "mcp_templates.js" => Some(include_str!("../../../../web/js/mcp_templates.js")),
        "connect_editor.js" => Some(include_str!("../../../../web/js/connect_editor.js")),
        "topology.js" => Some(include_str!("../../../../web/js/topology.js")),
        "charts.js" => Some(include_str!("../../../../web/js/charts.js")),
        "log_viewer.js" => Some(include_str!("../../../../web/js/log_viewer.js")),
        "tab_overview.js" => Some(include_str!("../../../../web/js/tab_overview.js")),
        "tab_credentials.js" => Some(include_str!("../../../../web/js/tab_credentials.js")),
        "tab_connect.js" => Some(include_str!("../../../../web/js/tab_connect.js")),
        "tab_runtime.js" => Some(include_str!("../../../../web/js/tab_runtime.js")),
        "tab_settings.js" => Some(include_str!("../../../../web/js/tab_settings.js")),
        "metrics.js" => Some(include_str!("../../../../web/js/metrics.js")),
        _ => None,
    };
    match body {
        Some(content) => (
            [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
            content,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
