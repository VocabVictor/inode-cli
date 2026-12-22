use anyhow::{Result, ensure};
use image::{DynamicImage, ImageReader, Limits};
use std::io::Cursor;
use std::{io::Read, path::Path};

pub const MAX_CAPTCHA_BYTES: usize = 1024 * 1024;

pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_CAPTCHA_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_CAPTCHA_BYTES,
        "CAPTCHA image is too large"
    );
    Ok(bytes)
}

/// Apply the same limits for terminal rendering and automatic recognition.
pub fn decode(bytes: &[u8]) -> Result<DynamicImage> {
    ensure!(
        bytes.len() <= MAX_CAPTCHA_BYTES,
        "CAPTCHA image is too large"
    );
    let mut reader = ImageReader::new(Cursor::new(bytes)).with_guessed_format()?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(512);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode()?;
    ensure!(
        image.width() > 0 && image.height() > 0 && image.width() <= 2048 && image.height() <= 512,
        "Unsupported CAPTCHA dimensions"
    );
    Ok(image)
}
