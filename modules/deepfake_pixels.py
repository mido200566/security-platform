from __future__ import annotations

import io

import numpy as np
from PIL import Image, ImageFilter

GRID, FFT_SIZE, MAX_SIDE = 8, 512, 2048
STD_LUMA_SUM = 3688
PEAK_LOG_RATIO = 2.5  # ~12x the radial-average magnitude; Rayleigh-distributed noise bins never get close
AI_SIZES = {(512, 512), (768, 768), (1024, 1024), (1024, 1792), (1792, 1024), (1152, 896), (896, 1152), (1216, 832),
            (832, 1216), (1344, 768), (768, 1344), (1536, 640), (640, 1536), (1536, 1024), (1024, 1536), (2048, 2048)}


def jpeg_quality(im: Image.Image) -> int | None:
    tables = getattr(im, "quantization", None)
    if not tables or 0 not in tables:
        return None
    scale = sum(tables[0]) * 100 / STD_LUMA_SUM
    return int(round((200 - scale) / 2 if scale <= 100 else 5000 / scale))


def _blocks(arr: np.ndarray, fn) -> np.ndarray:
    h, w = arr.shape[0] // GRID, arr.shape[1] // GRID
    return np.array([fn(arr[r * h:(r + 1) * h, c * w:(c + 1) * w]) for r in range(GRID) for c in range(GRID)])


def _spread(values: np.ndarray) -> tuple[float, float]:
    mean, median = float(values.mean()), float(np.median(values))
    return (round(float(values.std()) / mean, 3) if mean else 0.0), (round(float(values.max()) / median, 3) if median else 0.0)


def ela(rgb: Image.Image) -> dict:
    buf = io.BytesIO()
    rgb.save(buf, "JPEG", quality=90)
    resaved = Image.open(io.BytesIO(buf.getvalue())).convert("RGB")
    diff = np.abs(np.asarray(rgb, np.int16) - np.asarray(resaved, np.int16)).max(axis=2).astype(np.float32)
    cv, ratio = _spread(_blocks(diff, np.mean))
    return {"mean": round(float(diff.mean()), 3), "p99": round(float(np.percentile(diff, 99)), 2),
            "block_cv": cv, "block_max_ratio": ratio}


def noise(gray: Image.Image) -> dict:
    arr = np.asarray(gray, np.float32)
    resid = arr - np.asarray(gray.filter(ImageFilter.MedianFilter(3)), np.float32)
    textured = _blocks(arr, np.std) > 4
    stds = _blocks(resid, np.std)
    cv, ratio = _spread(stds[textured]) if textured.sum() >= 8 else (0.0, 0.0)
    return {"level": round(float(np.median(stds)), 3), "block_cv": cv, "block_max_ratio": ratio,
            "textured_blocks": int(textured.sum())}


def spectrum(gray: Image.Image, is_jpeg: bool) -> dict:
    arr = np.asarray(gray, np.float32)
    size = min(FFT_SIZE, 1 << int(np.log2(min(arr.shape))))
    if size < 128:
        return {"skipped": "image too small"}
    top, left = (arr.shape[0] - size) // 2, (arr.shape[1] - size) // 2
    crop = arr[top:top + size, left:left + size]
    win = np.outer(np.hanning(size), np.hanning(size))
    mag = np.log1p(np.abs(np.fft.fftshift(np.fft.fft2((crop - crop.mean()) * win))))
    yy, xx = np.indices(mag.shape) - size // 2
    radius = np.hypot(yy, xx).astype(int)
    radial = np.bincount(radius.ravel(), mag.ravel()) / np.maximum(np.bincount(radius.ravel()), 1)
    resid = mag - radial[radius]
    mask = (radius > size * 0.1) & (radius < size * 0.48) & (np.abs(yy) > 2) & (np.abs(xx) > 2)
    if crop.std() < 2:
        return {"skipped": "image has too little texture"}
    if is_jpeg:
        step = size // 8
        on_grid = (np.abs((yy + step // 2) % step - step // 2) <= 1) | (np.abs((xx + step // 2) % step - step // 2) <= 1)
        mask &= ~on_grid
    power = np.expm1(mag) ** 2
    return {"periodic_peaks": int((resid[mask] > PEAK_LOG_RATIO).sum()) // 2,
            "high_freq_ratio": round(float(power[radius > size // 4].sum() / power.sum()), 5) if power.sum() else 0.0}


def analyze(im: Image.Image) -> dict:
    rgb = im.convert("RGB")
    if max(rgb.size) > MAX_SIDE:
        left, top = max((rgb.width - MAX_SIDE) // 2, 0), max((rgb.height - MAX_SIDE) // 2, 0)
        rgb = rgb.crop((left, top, left + min(rgb.width, MAX_SIDE), top + min(rgb.height, MAX_SIDE)))
    gray = rgb.convert("L")
    is_jpeg = im.format == "JPEG"
    return {"jpeg_quality": jpeg_quality(im) if is_jpeg else None, "ai_typical_size": im.size in AI_SIZES,
            "analyzed_size": list(rgb.size), "ela": ela(rgb), "noise": noise(gray),
            "spectrum": spectrum(gray, is_jpeg)}
