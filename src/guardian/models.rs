use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct GuardianStatus {
    pub subscribed: bool,
    pub uid: i64,

    #[serde(rename = "maxBytes")]
    pub max_bytes: String,

    pub limited_bandwidth: bool,
}

// Response returned by Guardian's /api/v1/fpn/token endpoint.
#[derive(Deserialize)]
pub struct GuardianProxyPass {
    pub token: String,
}
