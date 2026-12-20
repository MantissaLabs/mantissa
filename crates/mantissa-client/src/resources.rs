use crate::gpu::GpuRequest;
use serde::{Deserialize, Serialize};

/// Shared resource requirements for one replica, job attempt, agent run or sandbox.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct WorkloadResources {
    #[cfg_attr(feature = "openapi", schema(minimum = 1))]
    pub cpu_millis: u64,
    #[cfg_attr(feature = "openapi", schema(minimum = 1))]
    pub memory_mb: u64,
    #[serde(
        default,
        skip_serializing_if = "GpuRequest::is_empty",
        deserialize_with = "GpuRequest::requested"
    )]
    pub gpu: GpuRequest,
}

impl WorkloadResources {
    /// Convert manifest MiB to the byte count used by the scheduler.
    pub fn memory_bytes(&self) -> u64 {
        self.memory_mb.saturating_mul(1 << 20)
    }
}

/// Converts CPU quantities to the exact millicore count sent to the daemon.
pub fn parse_cpu(raw: &str) -> Result<u64, String> {
    let value = raw.trim();
    let (number, scale) = value
        .strip_suffix('m')
        .map_or((value, 1000), |number| (number, 1));

    parse_scaled_quantity(number, scale).map_err(|reason| {
        format!("invalid CPU quantity '{raw}': {reason}. Use cores (0.5) or millicores (500m)")
    })
}

/// Converts memory and capacity quantities to bytes before submitting a request.
pub fn parse_bytes(raw: &str) -> Result<u64, String> {
    let value = raw.trim();
    let unit_start = value
        .find(|character: char| !character.is_ascii_digit() && character != '.')
        .unwrap_or(value.len());
    let (number, unit) = value.split_at(unit_start);
    let scale = match unit.trim() {
        "" | "B" => 1,
        "kB" | "KB" => 1000,
        "MB" => 1000_u64.pow(2),
        "GB" => 1000_u64.pow(3),
        "TB" => 1000_u64.pow(4),
        "PB" => 1000_u64.pow(5),
        "EB" => 1000_u64.pow(6),
        "Ki" | "KiB" => 1 << 10,
        "Mi" | "MiB" => 1 << 20,
        "Gi" | "GiB" => 1 << 30,
        "Ti" | "TiB" => 1 << 40,
        "Pi" | "PiB" => 1 << 50,
        "Ei" | "EiB" => 1 << 60,
        _ => {
            return Err(format!(
                "unknown byte unit in '{raw}'. Use B, MB, MiB, GiB, or larger units"
            ));
        }
    };

    parse_scaled_quantity(number, scale)
        .map_err(|reason| format!("invalid byte quantity '{raw}': {reason}"))
}

/// Uses integer arithmetic so requests are never rounded up or silently truncated.
fn parse_scaled_quantity(number: &str, scale: u64) -> Result<u64, String> {
    let number = number.trim();
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("expected a positive decimal number".to_string());
    }

    let whole = whole.parse::<u64>().map_err(|_| "quantity is too large")?;
    let whole = whole.checked_mul(scale).ok_or("quantity is too large")?;

    let fraction = fraction.trim_end_matches('0');
    let fractional_units = if fraction.is_empty() {
        0
    } else {
        let digits = u32::try_from(fraction.len()).map_err(|_| "too many decimal places")?;
        let divisor = 10_u128
            .checked_pow(digits)
            .ok_or("too many decimal places")?;
        let numerator = fraction
            .parse::<u128>()
            .ok()
            .and_then(|value| value.checked_mul(u128::from(scale)))
            .ok_or("too many decimal places")?;
        if numerator % divisor != 0 {
            return Err("quantity must resolve to whole bytes or millicores".to_string());
        }

        u64::try_from(numerator / divisor).map_err(|_| "quantity is too large")?
    };

    let quantity = whole
        .checked_add(fractional_units)
        .ok_or("quantity is too large")?;
    if quantity == 0 {
        return Err("quantity must be greater than zero".to_string());
    }

    Ok(quantity)
}
