use axum::{
    Router,
    extract::{Form, State},
    http::StatusCode,
    response::Html,
    routing::get,
};
use bollwark_verify::{Client, Verdict};
use serde::Deserialize;

#[derive(Deserialize)]
struct Contact {
    #[serde(rename = "captcha-token")]
    token: String,
    message: String,
}

async fn contact(State(client): State<Client>, Form(form): Form<Contact>) -> StatusCode {
    if form.token.trim().is_empty() || form.message.trim().is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    match client.verify(&form.token).await {
        Ok(Verdict::Passed { .. }) => StatusCode::OK, // Deliver the message here.
        Ok(Verdict::Expired | Verdict::Replayed) => StatusCode::CONFLICT,
        Ok(Verdict::Blocked { .. }) => StatusCode::FORBIDDEN,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[tokio::main]
async fn main() {
    let site = std::env::var("BOLLWARK_SITE_KEY").expect("BOLLWARK_SITE_KEY");
    assert!(!site.is_empty() && site.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'));
    let secret = std::env::var("BOLLWARK_SECRET_KEY").expect("BOLLWARK_SECRET_KEY");
    let api = "https://api.bollwark.eu";
    let page = format!(
        r#"<!doctype html>
<form method="post">
  <label>Message <textarea name="message" required></textarea></label>
  <div data-bollwark-sitekey="{site}"></div>
  <button>Send</button>
</form>
<script src="{api}/v1/widget.js" data-bollwark-only defer></script>"#
    );
    let app = Router::new()
        .route("/", get(move || async move { Html(page) }).post(contact))
        .with_state(Client::new(api, secret));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3100")
        .await
        .unwrap();
    axum::serve(listener, app).await.unwrap();
}
