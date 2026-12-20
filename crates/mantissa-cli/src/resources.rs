pub(crate) use mantissa_client::resources::{parse_bytes, parse_cpu};

/// Shows fractional CPUs below one core in millicores and larger requests in cores.
pub(crate) fn format_cpu(millicores: u64) -> String {
    if millicores < 1000 {
        return format!("{millicores}m");
    }

    let cores = millicores / 1000;
    let remainder = millicores % 1000;
    if remainder == 0 {
        return cores.to_string();
    }

    let fraction = format!("{remainder:03}");
    format!("{cores}.{}", fraction.trim_end_matches('0'))
}

/// Uses binary units consistently for memory and storage in terminal output.
pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

    if bytes < 1024 {
        return format!("{bytes} B");
    }

    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    let formatted = format!("{value:.1}");
    format!("{} {}", formatted.trim_end_matches(".0"), UNITS[unit])
}

/// Preserves the distinction between missing capacity information and zero bytes.
pub(crate) fn format_optional_bytes(bytes: Option<u64>) -> String {
    bytes.map(format_bytes).unwrap_or_else(|| "-".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Equivalent CPU units must produce identical admission requests without floating-point loss.
    #[test]
    fn cpu_quantities_preserve_millicore_precision() {
        assert_eq!(parse_cpu("500m").unwrap(), 500);
        assert_eq!(parse_cpu("0.5").unwrap(), 500);
        assert_eq!(parse_cpu("1.001").unwrap(), 1001);
        assert_eq!(parse_cpu("2").unwrap(), 2000);
        assert_eq!(parse_cpu("18446744073709551.615").unwrap(), u64::MAX);
    }

    /// Invalid requests must fail before admission rather than round into a different CPU limit.
    #[test]
    fn cpu_quantities_reject_zero_rounding_and_overflow() {
        for input in [
            "0",
            "-1",
            "NaN",
            "1e3",
            "0.0001",
            "0.5m",
            "18446744073709551.616",
        ] {
            assert!(parse_cpu(input).is_err(), "accepted {input}");
        }
    }

    /// Decimal and binary suffixes have different scales, and fractional sizes must remain exact.
    #[test]
    fn byte_quantities_distinguish_decimal_and_binary_units() {
        assert_eq!(parse_bytes("512").unwrap(), 512);
        assert_eq!(parse_bytes("512B").unwrap(), 512);
        assert_eq!(parse_bytes("500MB").unwrap(), 500_000_000);
        assert_eq!(parse_bytes("512MiB").unwrap(), 512 << 20);
        assert_eq!(parse_bytes("512Mi").unwrap(), 512 << 20);
        assert_eq!(parse_bytes("1.5GiB").unwrap(), 1536 << 20);
        assert_eq!(parse_bytes(" 1 KiB ").unwrap(), 1024);
        assert_eq!(parse_bytes("0.125KiB").unwrap(), 128);
        assert_eq!(parse_bytes("18446744073709551615B").unwrap(), u64::MAX);
    }

    /// Unsupported units and non-integral byte counts must never silently change a memory request.
    #[test]
    fn byte_quantities_reject_invalid_values_and_overflow() {
        for input in [
            "",
            "0",
            "-1",
            "1.2.3MiB",
            "1mb",
            "1e3",
            "0.1B",
            "0.1KiB",
            "16EiB",
            "18446744073709551616",
        ] {
            assert!(parse_bytes(input).is_err(), "accepted {input}");
        }
    }

    /// Displayed CPU values remain exact even for quantities beyond floating-point integer precision.
    #[test]
    fn cpu_display_round_trips_exact_requests() {
        for quantity in [1, 250, 1000, 1001, 1250, u64::MAX] {
            assert_eq!(parse_cpu(&format_cpu(quantity)).unwrap(), quantity);
        }
    }

    /// Missing capacities and small allocations must remain distinguishable in human-readable output.
    #[test]
    fn byte_display_preserves_zero_small_and_missing_values() {
        assert_eq!(format_optional_bytes(None), "-");
        assert_eq!(format_optional_bytes(Some(0)), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(512 << 10), "512 KiB");
        assert_eq!(format_bytes(1536 << 20), "1.5 GiB");
        assert_eq!(format_bytes(1 << 60), "1 EiB");
    }
}
