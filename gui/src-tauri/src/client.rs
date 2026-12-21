use netguard_client_core::{
    decode_json, validate_id, validate_mac, validate_token, Alert, Device, DeviceDetail, Page,
    Result, Status, Trust,
};
use reqwest::{header, Client, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use std::{collections::HashSet, sync::Arc, time::Duration};
use url::Url;

#[derive(Clone)]
pub struct DaemonClient {
    url: Url,
    http: Client,
    token: Arc<str>,
}
pub struct Data {
    pub status: Status,
    pub devices: Vec<Device>,
    pub alerts: Vec<Alert>,
}
impl DaemonClient {
    pub fn new(url: Url, token: &str) -> Result<Self> {
        validate_token(token)?;
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| "Invalid token")?;
        authorization.set_sensitive(true);
        let mut headers = header::HeaderMap::new();
        headers.insert(header::AUTHORIZATION, authorization);
        let http = Client::builder()
            .default_headers(headers)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| "Cannot initialize HTTP client")?;
        Ok(Self {
            url,
            http,
            token: Arc::from(token),
        })
    }
    fn route(&self, path: &str) -> Result<Url> {
        self.url.join(path).map_err(|_| "Invalid API route")
    }
    async fn send(request: RequestBuilder) -> Result<Response> {
        let response = request.send().await.map_err(|_| "Daemon unreachable")?;
        match response.status().as_u16() {
            200..=299 => Ok(response),
            401 | 403 => Err("Daemon rejected credentials"),
            _ => Err("Daemon request failed"),
        }
    }
    async fn json<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let mut response = Self::send(request.timeout(Duration::from_secs(10))).await?;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "Incomplete daemon response")?
        {
            if body.len() + chunk.len() > 2 * 1024 * 1024 {
                return Err("Daemon response too large");
            }
            body.extend_from_slice(&chunk);
        }
        decode_json(&body, Some(self.token.as_ref()))
    }
    pub async fn snapshot(&self) -> Result<Data> {
        let status = self.json(self.http.get(self.route("api/status")?)).await?;
        let mut devices = Vec::new();
        let mut device_macs = HashSet::new();
        let mut cursor = None;
        loop {
            let mut request = self
                .http
                .get(self.route("api/devices")?)
                .query(&[("limit", 200)]);
            if let Some(id) = cursor {
                request = request.query(&[("cursor", id)]);
            }
            let page: Page<Device> = self.json(request).await?;
            if page.items.len() > 200 || devices.len() + page.items.len() > 4096 {
                return Err("Device snapshot exceeds client limit");
            }
            if page.items.is_empty() && page.next_cursor.is_some() {
                return Err("Invalid empty page");
            }
            for device in page.items {
                if !device_macs.insert(device.mac.clone()) {
                    return Err("Duplicate device in snapshot");
                }
                devices.push(device);
            }
            match page.next_cursor {
                None => break,
                Some(id) if id > 0 && cursor.is_none_or(|old| id < old) => cursor = Some(id),
                _ => return Err("Invalid device pagination"),
            }
        }
        let alerts: Page<Alert> = self
            .json(
                self.http
                    .get(self.route("api/alerts")?)
                    .query(&[("limit", 200)]),
            )
            .await?;
        if alerts.items.len() > 200
            || alerts
                .items
                .iter()
                .map(|alert| alert.id)
                .collect::<HashSet<_>>()
                .len()
                != alerts.items.len()
        {
            return Err("Invalid alerts page");
        }
        Ok(Data {
            status,
            devices,
            alerts: alerts.items,
        })
    }
    pub async fn events(&self, last: Option<u64>) -> Result<Response> {
        let mut request = self
            .http
            .get(self.route("api/events")?)
            .header(header::ACCEPT, "text/event-stream");
        if let Some(id) = last {
            request = request.header("Last-Event-ID", id.to_string());
        }
        let response = tokio::time::timeout(Duration::from_secs(10), Self::send(request))
            .await
            .map_err(|_| "Event connection timed out")??;
        if !response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(';').next() == Some("text/event-stream"))
        {
            return Err("Invalid event content type");
        }
        Ok(response)
    }
    pub async fn detail(&self, mac: &str) -> Result<DeviceDetail> {
        let mac = validate_mac(mac)?;
        let detail: DeviceDetail = self
            .json(self.http.get(self.route(&format!("api/devices/{mac}"))?))
            .await?;
        if detail.device.mac != mac {
            return Err("Mismatched device detail");
        }
        Ok(detail)
    }
    pub async fn trust(&self, mac: &str, trust: Trust) -> Result<()> {
        let mac = validate_mac(mac)?;
        Self::send(
            self.http
                .post(self.route(&format!("api/devices/{mac}/trust"))?)
                .json(&serde_json::json!({"trust":trust}))
                .timeout(Duration::from_secs(10)),
        )
        .await?;
        Ok(())
    }
    pub async fn ack(&self, id: u64) -> Result<()> {
        validate_id(id)?;
        Self::send(
            self.http
                .post(self.route(&format!("api/alerts/{id}/ack"))?)
                .timeout(Duration::from_secs(10)),
        )
        .await?;
        Ok(())
    }
}
