#!/usr/bin/env python3
"""Browser-level tests for the Pyxis UI, using a mock Tauri backend.

Drives the REAL files in ../ui/ in headless Chrome. Rust is replaced by
mock-tauri.js, and the pyxis:// image protocol by generated images served at
http://pyxis.test/... All pages are served with the app's Content-Security-Policy,
so an inline script/style or a forbidden URL fails the run.

One-time setup (free tools):
    pip install --user playwright pillow
    # Chrome/Chromium: uses /usr/bin/google-chrome if present, otherwise run
    # `python3 -m playwright install chromium` once.

Run (from the repo root):
    python3 crates/pyxis-app/ui-test/run_ui_tests.py

Screenshots go to crates/pyxis-app/ui-test/screenshots/ (git-ignored).
NOT part of the shipped app.
"""

import io
import json
import mimetypes
import os
import random
import re
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

for _cand in [Path("/tmp/test-venv/lib/python3.14/site-packages")]:
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))

from PIL import Image, ImageDraw
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
UI = HERE.parent / "ui"
SHOTS = HERE / "screenshots"
APP = "http://app.test"
CSP = (
    "default-src 'self'; connect-src 'self'; "
    "img-src 'self' data: blob: http://pyxis.test; "
    "media-src http://pyxis.test"
)
CACHE = HERE / ".cache"  # generated test video (git-ignored)
PASSWORD = "correct horse"

# ---- The fake vault ----------------------------------------------------------
# (name, width, height) for images; width 0 = not an image (size in bytes).
FILES = [
    ("cover.png", 1600, 900),
    ("notes.txt", 0, 1200),
    ("clip.mp4", 0, 52_000_000),
    ("Vacation/beach.jpg", 1200, 800),
    ("Vacation/notes.txt", 0, 300),
    ("Vacation/2023/x1.jpg", 800, 1200),
    ("Vacation/2023/x2.jpg", 800, 1200),
    ("Vacation/2024/img1.jpg", 1024, 768),
    ("Vacation/2024/img2.jpg", 1024, 768),
    ("Vacation/2024/img10.jpg", 4000, 3000),
    ("Vacation/2024/Day trip/a.png", 640, 480),
    ("Vacation/2024/Day trip/b.png", 480, 640),
] + [(f"Vacation/2024/Burst/burst-{i:02}.jpg", 900, 600) for i in range(1, 13)] + [
    ("Family/kid.webp", 700, 700),
    ("Family/Old/scan.bmp", 1000, 700),
    ("Family/Old/Older/photo.gif", 500, 400),
    ("Broken/bad.jpg", 800, 600),  # served as an error: must be skipped
    ("Docs/report.pdf", 0, 250_000),
    ("Weird/<img src=x onerror=alert(1)>.png", 300, 300),  # must render as text
    # Videos (width 0, size in bytes). sample/clip play real WebM bytes;
    # broken = "damaged", old.avi = "unsupported", weird.mp4 = undecodable.
    ("Family/Clips/sample.webm", 0, 400_000),
    ("Family/Clips/a-still.png", 640, 360),
    ("Family/Clips/broken.webm", 0, 1000),
    ("Family/Clips/old.avi", 0, 1000),
    ("Family/Clips/weird.mp4", 0, 1000),
]
VACATION_IMAGES = [n for n, w, _ in FILES if w and n.startswith("Vacation/")]
ALL_IMAGES = [n for n, w, _ in FILES if w]

PALETTE = ["#2563eb", "#16a34a", "#db2777", "#ea580c", "#7c3aed", "#0891b2", "#ca8a04", "#dc2626"]


def hex_id(n):
    return format(n, "032x")


# Ids are assigned in order by the mock (1, 2, 3, ...).
BY_ID = {hex_id(i + 1): f for i, f in enumerate(FILES)}
IMAGE_CACHE = {}
REQUESTS = []  # (kind, id) of every pyxis:// request, to check nothing loads after Lock
VIDEO_URLS = []  # full URL of every video request (to check the token is used)
BULK_JPEG = None  # one shared JPEG for bulk thumbnail cards (see bulk_images)


def make_image(name, w, h, thumb):
    key = (name, thumb)
    if key in IMAGE_CACHE:
        return IMAGE_CACHE[key]
    color = PALETTE[hash(name) % len(PALETTE)]
    img = Image.new("RGB", (w, h), color)
    d = ImageDraw.Draw(img)
    # A grid and an arrow so zoom, pan and rotation are visible in screenshots.
    step = max(w, h) // 8
    for x in range(0, w, step):
        d.line([(x, 0), (x, h)], fill="#ffffff40", width=max(1, w // 400))
    for y in range(0, h, step):
        d.line([(0, y), (w, y)], fill="#ffffff40", width=max(1, w // 400))
    d.polygon([(w * 0.5, h * 0.15), (w * 0.62, h * 0.35), (w * 0.38, h * 0.35)], fill="white")
    label = name.split("/")[-1]
    d.rectangle([0, h - h // 7, w, h], fill="#00000099")
    d.text((w * 0.04, h - h // 8), label, fill="white", font_size=max(12, h // 14))
    if thumb:
        img.thumbnail((256, 256))
    buf = io.BytesIO()
    img.save(buf, "JPEG" if thumb else "PNG")
    IMAGE_CACHE[key] = buf.getvalue()
    return IMAGE_CACHE[key]


def bulk_jpeg():
    """One small JPEG reused for every bulk test thumbnail."""
    global BULK_JPEG
    if BULK_JPEG is None:
        img = Image.new("RGB", (256, 256), (30, 90, 140))
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=80)
        BULK_JPEG = buf.getvalue()
    return BULK_JPEG


def serve_app(route):
    """Serves ../ui/ like Tauri does, with the app's CSP header."""
    path = route.request.url[len(APP):].split("?")[0] or "/"
    if path == "/":
        path = "/index.html"
    file = (UI / path.lstrip("/")).resolve()
    if UI not in file.parents or not file.is_file():
        return route.fulfill(status=404, body="not found")
    ctype = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
    if file.suffix in (".js", ".mjs"):
        ctype = "text/javascript"
    route.fulfill(status=200, body=file.read_bytes(), headers={
        "Content-Type": ctype,
        "Content-Security-Policy": CSP,
    })


def test_video():
    """A small real VP9/Opus WebM (made once with ffmpeg, then cached)."""
    out = CACHE / "sample.webm"
    if not out.exists():
        CACHE.mkdir(exist_ok=True)
        subprocess.run([
            "ffmpeg", "-loglevel", "error", "-y",
            "-f", "lavfi", "-i", "testsrc=size=640x360:rate=25:duration=20",
            "-f", "lavfi", "-i", "sine=frequency=440:duration=20",
            "-c:v", "libvpx-vp9", "-b:v", "300k", "-deadline", "realtime", "-cpu-used", "8",
            "-c:a", "libopus", "-shortest", str(out),
        ], check=True)
    return out.read_bytes()


VIDEO_TESTS = shutil.which("ffmpeg") is not None or (CACHE / "sample.webm").exists()


def serve_video(route, name, headers):
    """Video bytes with HTTP Range support, like src/video.rs."""
    if "broken" in name:
        return route.fulfill(status=422, body="damaged", headers=headers)
    if name.endswith(".avi"):
        return route.fulfill(status=415, body="unsupported", headers=headers)
    body = b"not a video at all" * 50 if name.endswith("weird.mp4") else test_video()
    total = len(body)
    headers = {**headers, "Accept-Ranges": "bytes",
               "Content-Type": "video/mp4" if name.endswith(".mp4") and "weird" in name else "video/webm"}
    rng = route.request.headers.get("range", "")
    if rng.startswith("bytes="):
        first, _, last = rng[6:].partition("-")
        start = int(first or 0)
        end = min(int(last) if last else total - 1, total - 1, start + 2 * 1024 * 1024 - 1)
        if start >= total:
            return route.fulfill(status=416, body=b"", headers={**headers, "Content-Range": f"bytes */{total}"})
        headers["Content-Range"] = f"bytes {start}-{end}/{total}"
        return route.fulfill(status=206, body=body[start:end + 1], headers=headers)
    route.fulfill(status=200, body=body, headers=headers)


def serve_gv(route):
    """Stands in for the Rust pyxis:// protocol (media.rs) and, under /loop/,
    for the Linux loopback video server (loopback.rs)."""
    parts = route.request.url.split("/")
    kind, ident = parts[-2], parts[-1]
    REQUESTS.append((kind, ident))
    if kind == "video":
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
        f = BY_ID.get(ident)
        VIDEO_URLS.append(route.request.url)
        if not f or f[1]:
            return route.fulfill(status=404, body="no", headers=headers)
        return serve_video(route, f[0], headers)
    f = BY_ID.get(ident)
    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    if not f or not f[1]:
        return route.fulfill(status=415 if f else 404, body="no", headers=headers)
    name, w, h = f
    if name.startswith("Broken/"):
        return route.fulfill(status=422, body="damaged", headers=headers)
    if name.startswith("pic-") and name.endswith(".jpg"):
        body = bulk_jpeg()
        headers["Content-Type"] = "image/jpeg"
    else:
        body = make_image(name, w, h, kind == "thumb")
        headers["Content-Type"] = "image/jpeg" if kind == "thumb" else "image/png"
    route.fulfill(status=200, body=body, headers=headers)


# ---- Tiny test framework ----------------------------------------------------------

RESULTS = []


def scenario(fn):
    RESULTS.append(fn)
    return fn


# The phone (Android) scenarios: a 390x844 touch screen (a typical phone in
# CSS pixels), and the mock answering like the Android build
# (window.__MOCK_PLATFORM = "android", see mock-tauri.js).
PHONE = {"width": 390, "height": 844}


def phone_scenario(fn):
    fn.phone = True
    return scenario(fn)


def check(cond, message):
    if not cond:
        raise AssertionError(message)


def wait_until(page, js, timeout=5.0, message=None):
    """Polls a JS expression from Python (works with the fake clock too)."""
    end = time.time() + timeout
    while time.time() < end:
        if page.evaluate(js):
            return
        time.sleep(0.03)
    raise AssertionError(message or f"timed out waiting for: {js}")


def text(page, sel):
    return page.locator(sel).inner_text()


def visible(page, sel):
    return page.locator(sel).is_visible()


def unlock(page):
    page.click("#btn-pick")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#grid .card, #file-rows tr').length > 0")


def open_folder(page, *names):
    for name in names:
        page.locator(".card.folder .card-main, .folder-row button.link").filter(has_text=name).first.click()


def viewer_loaded(page):
    """True when the visible layer has finished loading and the spinner is gone."""
    wait_until(page, """(() => {
        const img = document.querySelector('.layer.shown');
        return img && img.complete && img.naturalWidth > 0 &&
               document.getElementById('viewer-spinner').classList.contains('hidden');
    })()""", message="image never finished loading")


def layer_var(page, name):
    return page.evaluate(
        f"getComputedStyle(document.querySelector('.layer.shown')).getPropertyValue('{name}').trim()"
    )


# ---- Scenarios -------------------------------------------------------------------------


@scenario
def unlock_flow(page):
    page.click("#btn-pick")
    page.fill("#password", "wrong")
    page.click("#btn-password-go")
    wait_until(page, "document.getElementById('password-error').textContent.includes('Wrong password')")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    check(page.input_value("#password") == "", "password field is cleared after unlock")
    check("1 damaged" in text(page, "#summary"), "damaged count shown")


@scenario
def create_vault_algorithm_choice(page):
    """Create screen: the Encryption menu, its help line, and what gets sent."""
    def create(choice):
        page.evaluate("window.__mock.pickKind = 'empty'")
        page.click("#btn-new")
        page.wait_for_selector("#screen-password:not(.hidden)")
        check(visible(page, "#algorithm"), "algorithm menu shown when creating")
        check(page.input_value("#algorithm") == "xchacha20poly1305", "XChaCha is the default")
        check("Recommended" in text(page, "#algorithm-help"), "default has its explanation")
        if choice:
            page.select_option("#algorithm", choice)
            check("AES hardware" in text(page, "#algorithm-help"), "help line follows the menu")
        page.fill("#password", PASSWORD)
        page.fill("#password-confirm", PASSWORD)
        page.click("#btn-password-go")
        page.wait_for_selector("#screen-vault:not(.hidden)")
        call = page.evaluate("window.__mock.calls.filter(c => c.cmd === 'create_vault').pop()")
        return call["args"]

    args = create(None)
    check(args["algorithm"] == "xchacha20poly1305", f"default sent: {args}")
    wait_until(page, "document.getElementById('vault-algorithm').textContent === 'XChaCha20-Poly1305'")
    page.screenshot(path=str(SHOTS / "create-default-badge.png"))
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(text(page, "#vault-algorithm") == "", "badge cleared on lock")

    args = create("aes256gcm")
    check(args["algorithm"] == "aes256gcm", f"AES sent: {args}")
    wait_until(page, "document.getElementById('vault-algorithm').textContent === 'AES-256-GCM'")
    page.click("#btn-lock")

    # Back to an existing vault: no menu, and the badge shows the vault's own algorithm.
    page.evaluate("window.__mock.pickKind = 'vault'")
    page.click("#btn-pick")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(not visible(page, "#algorithm"), "no algorithm menu when unlocking")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.getElementById('vault-algorithm').textContent === 'AES-256-GCM'")


@scenario
def create_screen_screenshot(page):
    page.evaluate("window.__mock.pickKind = 'empty'")
    page.click("#btn-new")
    page.wait_for_selector("#screen-password:not(.hidden)")
    page.select_option("#algorithm", "aes256gcm")
    page.screenshot(path=str(SHOTS / "create-vault-algorithm.png"))


@scenario
def folders_and_breadcrumbs(page):
    unlock(page)
    page.click("#view-grid")
    folders = page.locator(".card.folder .card-label").all_inner_texts()
    check(folders == ["Broken", "Docs", "Family", "Vacation", "Weird"], f"top folders sorted: {folders}")
    files = page.locator(".card.file .card-label").all_inner_texts()
    check(files == ["clip.mp4", "cover.png", "notes.txt"], f"top files: {files}")
    open_folder(page, "Vacation")
    open_folder(page, "2024")
    crumbs = page.locator("#breadcrumbs .crumb").all_inner_texts()
    check(crumbs == ["Vault", "Vacation", "2024"], f"breadcrumbs {crumbs}")
    names = page.locator(".card.file .card-label").all_inner_texts()
    check(names == ["img1.jpg", "img2.jpg", "img10.jpg"], f"natural order {names}")
    check(page.locator(".card.folder .card-label").all_inner_texts() == ["Burst", "Day trip"], "sub-folders first")
    check("2 folders · 3 files · 3 images" in text(page, "#summary"), text(page, "#summary"))
    # Thumbnails come from the pyxis protocol and load.
    wait_until(page, "[...document.querySelectorAll('#grid .thumb-img')].every(i => i.complete && i.naturalWidth > 0)")
    page.click("#breadcrumbs .crumb >> text=Vacation")
    check(page.locator("#breadcrumbs .crumb").all_inner_texts() == ["Vault", "Vacation"], "crumb navigation")
    page.click("#btn-up")
    check(page.locator("#breadcrumbs .crumb").all_inner_texts() == ["Vault"], "up button")
    check(page.locator("#btn-up").is_disabled(), "up disabled at top")
    open_folder(page, "Vacation")
    page.keyboard.press("Backspace")
    check(page.locator("#breadcrumbs .crumb").all_inner_texts() == ["Vault"], "Backspace goes up")


@scenario
def grid_list_toggle_and_sort(page):
    unlock(page)
    page.click("#view-list")
    check(visible(page, "#file-table") and not visible(page, "#grid"), "list view shown")
    rows = page.locator("#file-rows tr td.name").all_inner_texts()
    check(rows[:5] == ["Broken", "Docs", "Family", "Vacation", "Weird"], f"folders first in list {rows}")
    page.select_option("#sort-key", "size")
    page.click("#sort-dir")  # descending
    files = page.locator("#file-rows tr:not(.folder-row) td.name").all_inner_texts()
    check(files[0] == "clip.mp4", f"largest first: {files}")
    page.reload()
    unlock(page)
    check(visible(page, "#file-table"), "list view remembered after reload")
    check(page.input_value("#sort-key") == "size", "sort remembered")
    page.click("#view-grid")
    page.select_option("#sort-key", "name")
    page.click("#sort-dir")


@scenario
def search(page):
    unlock(page)
    page.click("#view-grid")
    page.fill("#search", "img")
    labels = page.locator(".card.file .card-label").all_inner_texts()
    check(sorted(labels) == sorted(["Vacation/2024/img1.jpg", "Vacation/2024/img2.jpg",
                                     "Vacation/2024/img10.jpg", "Weird/<img src=x onerror=alert(1)>.png"]),
          f"search results are flat full paths: {labels}")
    check("Search" in text(page, "#breadcrumbs"), "search crumb")
    page.locator(".card.file .card-main").first.click()
    page.wait_for_selector("#viewer:not(.hidden)")
    check(text(page, "#viewer-counter") == "1 / 4", "viewer opens over the search results")
    page.keyboard.press("Escape")
    page.press("#search", "Escape")
    check(page.locator(".card.folder").count() == 5, "search cleared")


@scenario
def xss_names_are_text(page):
    unlock(page)
    page.click("#view-list")
    open_folder(page, "Weird")
    cell = page.locator("#file-rows td.name").first.inner_text()
    check(cell == "<img src=x onerror=alert(1)>.png", f"name shown literally: {cell}")
    check(page.locator("#file-rows td.name img").count() == 0, "no element created from a name")
    page.click("#view-grid")


@scenario
def viewer_navigation_zoom_pan_rotate_info(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation", "2024")
    page.locator(".card.file .card-main").nth(2).click()  # img10.jpg, 4000x3000
    page.wait_for_selector("#viewer:not(.hidden)")
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "3 / 3", "counter")
    check(text(page, "#viewer-name") == "img10.jpg", "name")
    fit = text(page, "#v-zoom-level")
    check(int(fit.rstrip("%")) < 100, f"big image fitted: {fit}")
    check("active" in page.get_attribute("#v-fit", "class"), "fit mode active")

    page.keyboard.press("1")
    check(text(page, "#v-zoom-level") == "100%", "1 = actual size")
    check("can-pan" in page.get_attribute("#stage", "class"), "pannable when zoomed")
    box = page.locator("#stage").bounding_box()
    cx, cy = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
    page.mouse.move(cx, cy)
    page.mouse.down()
    page.mouse.move(cx + 5000, cy + 5000, steps=4)  # far beyond the edge
    page.mouse.up()
    tx = float(layer_var(page, "--tx").rstrip("px"))
    max_x = (4000 - box["width"]) / 2
    check(abs(tx - max_x) < 1.5, f"pan clamped to the edge: tx={tx} max={max_x}")

    page.keyboard.press("0")
    check(text(page, "#v-zoom-level") == fit, "0 = fit again")
    page.mouse.move(cx + 100, cy)
    page.mouse.wheel(0, -300)
    zoomed = int(text(page, "#v-zoom-level").rstrip("%"))
    check(zoomed > int(fit.rstrip("%")), "wheel zooms in")
    page.click("#v-zoom-out")
    page.keyboard.press("+")
    page.keyboard.press("2")
    check("active" in page.get_attribute("#v-fill", "class"), "fill mode")
    page.dblclick("#stage")
    check(text(page, "#v-zoom-level") == "100%", "double-click = 100%")
    page.dblclick("#stage")
    check(text(page, "#v-zoom-level") == fit, "double-click again = fit")

    page.keyboard.press("r")
    check(layer_var(page, "--r") == "90deg", "R rotates right")
    page.keyboard.press("Shift+R")
    page.keyboard.press("Shift+R")
    check(layer_var(page, "--r") == "270deg", "Shift+R rotates left")

    page.keyboard.press("i")
    check(visible(page, "#info-panel"), "info panel")
    info = text(page, "#info-list")
    check("4000 × 3000 px" in info and "Vacation/2024" in info and "Rotation" in info, info)

    page.keyboard.press("Home")
    viewer_loaded(page)
    check(text(page, "#viewer-name") == "img1.jpg", "Home")
    check(layer_var(page, "--r") == "0deg", "rotation resets per image")
    page.keyboard.press("ArrowRight")
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "2 / 3", "ArrowRight")
    page.keyboard.press("PageDown")
    viewer_loaded(page)
    page.keyboard.press("ArrowRight")  # at the end: stays
    check(text(page, "#viewer-counter") == "3 / 3", "stays at the end")
    page.keyboard.press("ArrowLeft")
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "2 / 3", "ArrowLeft")
    check(page.locator("#filmstrip .film").count() == 3, "filmstrip has every image")
    check("current" in page.locator("#filmstrip .film").nth(1).get_attribute("class"), "filmstrip highlights")
    page.locator("#filmstrip .film").nth(0).click()
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "1 / 3", "filmstrip click jumps")

    # fullscreen + Esc order: leave fullscreen first, then close
    page.keyboard.press("f")
    wait_until(page, "window.__mock.fullscreen === true")
    page.keyboard.press("Escape")
    wait_until(page, "window.__mock.fullscreen === false")
    check(visible(page, "#viewer"), "first Esc only leaves fullscreen")
    page.keyboard.press("Escape")
    check(not visible(page, "#viewer"), "second Esc closes")


@scenario
def viewer_screenshot_and_autohide(page):
    unlock(page)
    page.click("#view-grid")
    page.screenshot(path=str(SHOTS / "00-browser-root.png"))
    open_folder(page, "Vacation", "2024")
    wait_until(page, "[...document.querySelectorAll('#grid .thumb-img')].every(i => i.complete && i.naturalWidth > 0)")
    page.screenshot(path=str(SHOTS / "01-browser-grid.png"))
    page.click("#view-list")
    page.screenshot(path=str(SHOTS / "02-browser-list.png"))
    page.click("#view-grid")
    page.locator(".card.file .card-main").nth(0).click()
    viewer_loaded(page)
    page.keyboard.press("i")
    page.mouse.move(400, 400)
    page.screenshot(path=str(SHOTS / "03-viewer-info.png"))
    page.keyboard.press("i")
    page.mouse.move(420, 420)
    wait_until(page, "document.getElementById('viewer').classList.contains('idle')", timeout=5,
               message="toolbar never auto-hid")
    page.screenshot(path=str(SHOTS / "04-viewer-idle.png"))
    page.mouse.move(430, 430)
    check("idle" not in page.get_attribute("#viewer", "class"), "mouse move wakes the toolbar")


@scenario
def broken_image_error_state(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Broken")
    page.locator(".card.file .card-main").first.click()
    page.wait_for_selector("#viewer-error:not(.hidden)")
    check(page.locator(".layer.shown").count() == 0, "no stale image under the error")
    page.keyboard.press("Escape")
    check(page.locator(".card.file .card-art.no-thumb").count() == 1, "grid falls back to a type label")


def set_settings(page, **fields):
    """Opens the gear dialog (from the viewer or slideshow) and saves values."""
    page.click("#ss-settings" if visible(page, "#ss-controls") else "#v-settings")
    page.wait_for_selector("#ss-dialog[open]")
    for key, value in fields.items():
        sel = {"interval": "#ss-interval", "order": "#ss-order", "loop": "#ss-loop",
               "recursive": "#ss-recursive", "transition": "#ss-transition", "fit": "#ss-fit",
               "start": "#ss-start", "caption": "#ss-caption-mode",
               "progress": "#ss-show-progress"}[key]
        if isinstance(value, bool):
            page.set_checked(sel, value)
        elif sel in ("#ss-interval",):
            page.fill(sel, str(value))
        else:
            page.select_option(sel, value)
    page.click("#ss-save")
    wait_until(page, "!document.getElementById('ss-dialog').open")


LOADED_JS = """(() => {
    const img = document.querySelector('.layer.shown');
    return img && img.complete && img.naturalWidth > 0 &&
           document.getElementById('viewer-spinner').classList.contains('hidden');
})()"""


def play_through(page, max_slides, interval_ms=1000):
    """Plays the slideshow on the fake clock and returns the names shown.

    The clock moves in 100 ms steps until the slide changes, so no slide can
    be skipped by the test itself. If nothing changes for 3 intervals, the
    show has ended.
    """
    wait_until(page, LOADED_JS, message="first slide did not load")
    seen = [text(page, "#viewer-name")]
    while len(seen) < max_slides:
        before = (text(page, "#ss-counter"), page.evaluate("document.querySelector('.layer.shown').src"))
        changed = False
        for _ in range(3 * interval_ms // 100):
            page.clock.run_for(100)
            now = (text(page, "#ss-counter"), page.evaluate("document.querySelector('.layer.shown')?.src"))
            spinner = not page.evaluate("document.getElementById('viewer-spinner').classList.contains('hidden')")
            if now != before or spinner:
                changed = True
                break
        if not changed:
            break  # the show ended
        wait_until(page, LOADED_JS, message="slide did not load")
        seen.append(text(page, "#viewer-name"))
    return seen


@scenario
def slideshow_recursive_sequential_with_end(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation")
    # Settings from the viewer's gear (open any image first)
    page.locator(".card.file .card-main").first.click()
    viewer_loaded(page)
    set_settings(page, interval=1, order="sequential", loop=False, recursive=True,
                 start="beginning", transition="none", caption="path")
    page.keyboard.press("Escape")
    page.click("#btn-slideshow")
    page.wait_for_selector("#ss-controls:not(.hidden)")
    seen = play_through(page, 40)
    expected = [n.split("/")[-1] for n in sorted(VACATION_IMAGES, key=lambda n: (0,))]
    check(len(seen) == len(VACATION_IMAGES) == 20, f"recursive show played {len(seen)} of {len(VACATION_IMAGES)}: {seen}")
    check(seen[0] == "beach.jpg" and seen[1] == "x1.jpg", f"folder's own files first, then sub-folders: {seen[:4]}")
    i1, i2, i10 = seen.index("img1.jpg"), seen.index("img2.jpg"), seen.index("img10.jpg")
    check(i1 < i2 < i10, "natural order inside a folder")
    check(set(seen) == {n.split('/')[-1] for n in VACATION_IMAGES}, "every nested image exactly once")
    wait_until(page, "document.getElementById('ss-notice').textContent.includes('End of slideshow')",
               message="no end notice")
    check(text(page, "#ss-caption") == "Vacation/2024/Day trip", f"caption shows folder path: {text(page, '#ss-caption')}")
    page.keyboard.press("Escape")
    check(not visible(page, "#ss-controls") and visible(page, "#viewer"), "Esc leaves the slideshow")
    page.keyboard.press("Escape")


@scenario
def slideshow_shuffle_and_skip_failed(page):
    unlock(page)
    page.click("#view-grid")
    page.locator(".card.file .card-main").filter(has_text="cover.png").click()
    viewer_loaded(page)
    set_settings(page, interval=1, order="shuffle", loop=False, recursive=True, start="current",
                 transition="crossfade")
    page.keyboard.press(" ")  # start from the viewer, at the current image
    page.wait_for_selector("#ss-controls:not(.hidden)")
    seen = play_through(page, 60)
    playable = [n.split("/")[-1] for n in ALL_IMAGES if not n.startswith("Broken/")]
    # About 1 run in 27 the shuffle puts the broken image LAST. The show then
    # ends while trying it: the viewer already shows its name, but
    # there is nothing left to skip to, so play_through records it once.
    # That is correct behaviour, not a repeat, so drop it before counting.
    if len(seen) == len(playable) + 1 and seen[-1] == "bad.jpg":
        seen.pop()
    check(seen[0] == "cover.png", f"starts from the current image: {seen[:3]}")
    check(len(seen) == len(set(seen)) == len(playable), f"shuffle: all {len(playable)} playable once, got {len(seen)}: {seen}")
    check("bad.jpg" not in seen, "broken image skipped")
    in_order = sorted(seen) == seen
    check(not in_order, "shuffled")
    page.keyboard.press("Escape")
    page.keyboard.press("Escape")


@scenario
def slideshow_loop_nonrecursive_pause_speed(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation", "2024")
    page.locator(".card.file .card-main").first.click()
    viewer_loaded(page)
    set_settings(page, interval=1, order="sequential", loop=True, recursive=False, start="beginning",
                 transition="none", caption="name")
    page.click("#v-play")
    page.wait_for_selector("#ss-controls:not(.hidden)")
    seen = play_through(page, 7)
    check(seen == ["img1.jpg", "img2.jpg", "img10.jpg"] * 2 + ["img1.jpg"], f"loops, not recursive: {seen}")
    # Pause with Space: the clock moves but the slide doesn't.
    page.keyboard.press(" ")
    before = text(page, "#ss-counter")
    page.clock.run_for(5000)
    time.sleep(0.1)
    check(text(page, "#ss-counter") == before, "paused")
    check(text(page, "#ss-toggle") == "▶\ufe0e", "button shows play while paused")
    page.keyboard.press(" ")
    check(text(page, "#ss-toggle") == "❚❚", "resumed")
    page.click("#ss-faster")  # 1 s is the minimum
    check(text(page, "#ss-speed") == "1 s", "speed clamps at 1 s")
    page.click("#ss-slower")
    check(text(page, "#ss-speed") == "2 s", "slower")
    page.screenshot(path=str(SHOTS / "05-slideshow.png"))
    # The settings dialog opens over the running show and pauses it.
    page.click("#ss-settings")
    page.wait_for_selector("#ss-dialog[open]")
    page.screenshot(path=str(SHOTS / "06-slideshow-settings.png"))
    page.set_viewport_size({"width": 700, "height": 480})  # near the window's minimum size
    page.screenshot(path=str(SHOTS / "07-settings-small-window.png"))
    page.set_viewport_size({"width": 1280, "height": 800})
    check(text(page, "#ss-toggle") == "▶\ufe0e", "settings dialog pauses the show")
    page.click("#ss-cancel")
    wait_until(page, "document.getElementById('ss-toggle').textContent === '❚❚'",
               message="closing the dialog resumes")
    page.keyboard.press("Escape")
    page.keyboard.press("Escape")


@scenario
def settings_persist(page):
    unlock(page)
    page.locator(".card.file .card-main").filter(has_text="cover.png").click()
    viewer_loaded(page)
    set_settings(page, interval=7, order="shuffle", loop=True, recursive=False, fit="fill", caption="none")
    page.reload()
    unlock(page)
    stored = page.evaluate("localStorage.getItem('pyxis.slideshow.v1')")
    data = json.loads(stored)
    check(data["interval"] == 7 and data["order"] == "shuffle" and data["recursive"] is False, stored)
    check(PASSWORD not in stored and "id" not in data, "only settings are stored")
    page.locator(".card.file .card-main").filter(has_text="cover.png").click()
    viewer_loaded(page)
    page.click("#v-settings")
    check(page.input_value("#ss-interval") == "7", "interval restored")
    check(page.input_value("#ss-fit") == "fill", "fit restored")
    check(not page.is_checked("#ss-recursive"), "recursive restored")
    page.click("#ss-reset")
    check(page.is_checked("#ss-recursive"), "defaults: recursive ON")
    page.click("#ss-save")
    # Corrupt storage falls back to defaults instead of breaking.
    page.evaluate("localStorage.setItem('pyxis.slideshow.v1', '{not json')")
    page.reload()
    unlock(page)
    page.locator(".card.file .card-main").filter(has_text="cover.png").click()
    viewer_loaded(page)
    page.click("#v-settings")
    check(page.input_value("#ss-interval") == "5", "broken storage -> defaults")
    page.click("#ss-cancel")


@scenario
def empty_slideshow_message(page):
    unlock(page)
    open_folder(page, "Docs")
    page.click("#btn-slideshow")
    check("No images" in text(page, "#vault-message"), "friendly message for no images")
    check(not visible(page, "#viewer"), "viewer not opened")


@scenario
def add_into_current_folder_and_cancel(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Family")
    page.click("#btn-add")
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Added 1')")
    call = [c for c in page.evaluate("window.__mock.calls") if c["cmd"] == "add_files"][-1]
    check(call["args"] == {"prefix": "Family", "wipe": False}, f"prefix sent: {call}")
    check("new-photo.jpg" in page.locator(".card.file .card-label").all_inner_texts(), "new file listed in folder")

    page.click("#btn-add-folder")
    page.wait_for_selector("#progress-box:not(.hidden)")
    check(page.locator("#btn-add").is_disabled(), "buttons disabled while busy")
    check("[2/50]" in text(page, "#progress-label"), "overall progress label")
    page.click("#btn-cancel")
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Cancelled')")
    check("symbolic link" in text(page, "#vault-message"), "skipped items reported")
    check(not visible(page, "#progress-box"), "progress box hidden after")


@scenario
def indexing_progress_cancel_and_resume(page):
    """A vault whose index has to be (re)built: unlocking shows a calm
    "Indexing…" bar; Cancel stops it, the summary says what's left, and the
    next refresh finishes the job."""
    page.evaluate("window.__mock.indexing = { left: 3 }")
    page.click("#btn-pick")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "window.__mock.indexing === null && "
               "document.getElementById('progress-box').classList.contains('hidden')",
               message="the indexing bar should go away when indexing is done")
    check("not indexed" not in text(page, "#summary"), "complete listing has no pending note")

    page.evaluate("window.__mock.indexing = { left: 100000 }")
    page.click("#btn-add")  # any refresh re-checks the folder
    wait_until(page, "document.getElementById('progress-label').textContent.startsWith('Indexing')")
    check(page.locator("#btn-add").is_disabled(), "buttons disabled while indexing")
    check("damaged" not in text(page, "#progress-label").lower(), "nothing scary shown")
    page.click("#btn-cancel")
    wait_until(page, "document.getElementById('summary').textContent.includes('not indexed yet')")
    check(not visible(page, "#progress-box"), "bar hidden after cancel")
    check(not page.locator("#btn-add").is_disabled(), "buttons usable again")

    page.evaluate("window.__mock.indexing.left = 5")
    page.click("#btn-add")
    wait_until(page, "!document.getElementById('summary').textContent.includes('not indexed yet')",
               message="resumed indexing never finished")


@scenario
def lock_during_indexing(page):
    """Lock must work while the index is being built, and the half-finished
    listing must never show up on the locked page."""
    # Even if a listing answer arrived after Lock (Rust refuses to send one,
    # the mock is told to anyway), the page must throw it away.
    page.evaluate("window.__mock.indexing = { left: 100000 }; window.__mock.answerAfterLock = true")
    page.click("#btn-pick")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    wait_until(page, "document.getElementById('progress-label').textContent.startsWith('Indexing')")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    time.sleep(0.2)
    check(not visible(page, "#progress-box"), "no progress bar on the start screen")
    names = page.evaluate("document.querySelectorAll('#grid .card, #file-rows tr').length")
    check(names == 0, f"no names left in the page after Lock ({names})")


@scenario
def delete_folder_from_the_context_menu(page):
    """There are no per-item Delete/Export buttons any more: a folder is
    deleted from its context menu (or the selection bar / Delete key)."""
    unlock(page)
    page.click("#view-grid")
    check(page.locator("#grid .card-actions, #grid .card button.small").count() == 0,
          "no buttons on the cards")
    card = page.locator(".card.folder").filter(has_text="Docs")
    card.click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    page.locator("#context-menu .menu-item", has_text="Delete…").click()
    page.wait_for_selector("#delete-dialog[open]")
    check("Docs" in text(page, "#delete-text"), text(page, "#delete-text"))
    page.click("#delete-ok")
    wait_message(page, "Deleted 1 file")
    check(page.locator(".card.folder").filter(has_text="Docs").count() == 0, "folder gone")
    # The list view has no Actions column either.
    page.click("#view-list")
    headers = page.locator("#file-table thead th").count()
    check(headers == 4, f"4 columns (icon, name, type, size): {headers}")
    check(page.locator("#file-rows td.actions, #file-rows button.small").count() == 0, "no buttons in rows")


@scenario
def lock_button_stays_put_and_works_in_slideshow(page):
    """Lock must sit in the same top-right spot at any window size, and be
    reachable (and work) during a slideshow."""
    unlock(page)
    # Compare Lock's position in a wide and a very narrow window: it must
    # hug the right edge both times, never wrap to the left.
    for width in (1280, 700, 520):
        page.set_viewport_size({"width": width, "height": 600})
        box = page.evaluate("(() => { const r = document.getElementById('btn-lock').getBoundingClientRect();"
                            " return {right: r.right, top: r.top, w: innerWidth}; })()")
        check(box["w"] - box["right"] < 40, f"btn-lock not at right edge at {width}px: {box}")
        check(box["top"] < 40, f"btn-lock wrapped down at {width}px: {box}")
    page.set_viewport_size({"width": 1280, "height": 800})
    # Same for the lock inside the viewer bar.
    open_folder(page)
    page.click("#btn-slideshow")
    page.wait_for_selector("#ss-controls:not(.hidden)")
    page.mouse.move(300, 300)
    check(visible(page, "#ss-lock"), "no Lock button in the slideshow controls")
    # The slideshow also has its own fullscreen button, wired to the same state.
    check(visible(page, "#ss-fullscreen"), "no Fullscreen button in the slideshow controls")
    page.click("#ss-fullscreen")
    wait_until(page, "document.getElementById('ss-fullscreen').classList.contains('active')",
               message="ss-fullscreen should show the active state after a click")
    page.click("#ss-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")


@scenario
def slideshow_shuffle_button(page):
    """The slideshow's own shuffle button flips the Order setting live."""
    unlock(page)
    page.click("#btn-slideshow")
    page.wait_for_selector("#ss-controls:not(.hidden)")
    page.mouse.move(300, 300)
    get_order = "JSON.parse(localStorage.getItem(Object.keys(localStorage).find(k => k.includes('slideshow')))).order"
    page.click("#ss-shuffle")
    wait_until(page, "document.getElementById('ss-shuffle').classList.contains('active')",
               message="shuffle button should light up")
    check(page.evaluate(get_order) == "shuffle", "order setting should be shuffle")
    page.keyboard.press("s")  # the S key does the same toggle
    wait_until(page, "!document.getElementById('ss-shuffle').classList.contains('active')",
               message="S should turn shuffle off again")
    check(page.evaluate(get_order) == "sequential", "order setting should be sequential")
    page.click("#ss-exit")


@scenario
def lock_clears_viewer(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation", "2024")
    page.locator(".card.file .card-main").first.click()
    viewer_loaded(page)
    page.keyboard.press(" ")  # even during a slideshow
    page.wait_for_selector("#ss-controls:not(.hidden)")
    page.mouse.move(300, 300)
    page.click("#ss-exit")
    page.click("#v-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    n = len(REQUESTS)
    state = page.evaluate("""(() => ({
        // Decrypted images only (the logo is a static file of the app).
        srcs: [...document.querySelectorAll('img')]
            .filter(i => i.getAttribute('src') && !i.getAttribute('src').endsWith('logo-mark.svg')).length,
        viewerHidden: document.getElementById('viewer').classList.contains('hidden'),
        film: document.getElementById('filmstrip').children.length,
        grid: document.getElementById('grid').children.length,
        name: document.getElementById('viewer-name').textContent,
        info: document.getElementById('info-list').children.length,
    }))()""")
    check(state == {"srcs": 0, "viewerHidden": True, "film": 0, "grid": 0, "name": "", "info": 0}, f"after lock: {state}")
    page.clock.run_for(10_000)
    time.sleep(0.3)
    check(len(REQUESTS) == n, "no image requests after lock")
    check(page.evaluate("window.__mock.calls.at(-1).cmd") == "lock", "lock sent to Rust")


# ---- Video -------------------------------------------------------------------------------
# Needs ffmpeg once (to make the small WebM); skipped with a note otherwise.

PLAYER = "document.getElementById('player')"


def video_scenario(fn):
    if VIDEO_TESTS:
        RESULTS.append(fn)
    return fn


def open_clips(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Family", "Clips")


def open_card(page, name):
    page.locator(".card.file .card-main").filter(has_text=name).first.click()
    page.wait_for_selector("#viewer:not(.hidden)")


def video_ready(page):
    wait_until(page, f"{PLAYER}.readyState >= 1 && {PLAYER}.duration > 0", timeout=10,
               message="video metadata never loaded")


def released(page, what):
    """The source is dropped a frame after close (see releaseVideo)."""
    wait_until(page, f"{PLAYER}.paused && !{PLAYER}.hasAttribute('src') && {PLAYER}.readyState === 0",
               message=f"video element not released ({what})")


def player_time(page):
    return page.evaluate(f"{PLAYER}.currentTime")


@video_scenario
def video_player_controls_and_keys(page):
    open_clips(page)
    # Video tiles: a play symbol and a real button.
    card = page.locator(".card.kind-video").filter(has_text="sample.webm")
    wait_until(page, "document.querySelector('.card.kind-video .video-icon') !== null", message="video tile has a play icon")
    check(card.locator(".video-icon").count() == 1, "video tile has a play icon")
    check(card.locator("button.card-main").count() == 1, "video tile opens")
    open_card(page, "sample.webm")
    video_ready(page)
    check("video-mode" in page.get_attribute("#viewer", "class"), "video mode on")
    check(not visible(page, "#v-zoom-in") and not visible(page, "#v-play"), "image tools hidden")
    check(not visible(page, "#filmstrip"), "filmstrip hidden for video")
    for pin in ("#v-fullscreen", "#v-lock", "#v-close"):
        check(visible(page, pin), f"{pin} still in the pin group")
    check(visible(page, "#vc"), "video controls shown")
    token = page.evaluate("window.__mock.videoToken")
    check(f"/loop/{token}/video/" in VIDEO_URLS[-1], f"loopback URL with the session token: {VIDEO_URLS[-1]}")
    wait_until(page, f"{PLAYER}.currentTime > 0.2", timeout=10, message="video never started playing")

    page.keyboard.press(" ")
    wait_until(page, f"{PLAYER}.paused", message="Space pauses")
    wait_until(page, "document.getElementById('vc-play').getAttribute('aria-label') === 'Play'",
               message="play button shows Play when paused")
    page.keyboard.press("Home")
    check(player_time(page) == 0, "Home = start")
    page.keyboard.press("ArrowRight")
    check(abs(player_time(page) - 5) < 0.01, f"→ = +5s ({player_time(page)})")
    page.keyboard.press("l")
    check(abs(player_time(page) - 15) < 0.01, "L = +10s")
    page.keyboard.press("j")
    check(abs(player_time(page) - 5) < 0.01, "J = −10s")
    page.keyboard.press("ArrowLeft")
    page.keyboard.press("ArrowLeft")
    check(player_time(page) == 0, "← clamps at 0")
    page.keyboard.press("m")
    check(page.evaluate(f"{PLAYER}.muted"), "M mutes")
    # (the button updates on the element's "volumechange" event, a moment later)
    wait_until(page, "document.getElementById('vc-mute').classList.contains('active')", message="mute button lit")
    page.keyboard.press("m")
    check(not page.evaluate(f"{PLAYER}.muted"), "M unmutes")
    page.keyboard.press("ArrowDown")
    check(abs(page.evaluate(f"{PLAYER}.volume") - 0.95) < 0.001, "↓ lowers volume")
    page.select_option("#vc-speed", "1.5")
    check(page.evaluate(f"{PLAYER}.playbackRate") == 1.5, "speed menu")
    page.click("#vc-loop")
    check(page.get_attribute("#vc-loop", "aria-pressed") == "true", "loop button")
    page.locator("#vc-seek").fill("500")  # half way
    check(abs(player_time(page) - page.evaluate(f"{PLAYER}.duration") / 2) < 0.5, "seek bar")
    wait_until(page, "parseFloat(document.getElementById('vc-buffered').style.getPropertyValue('--b')) > 0",
               message="buffered indicator never moved")
    check(":" in text(page, "#vc-time") and "/ 0:20" in text(page, "#vc-time"), text(page, "#vc-time"))
    page.keyboard.press("i")
    info = text(page, "#info-list")
    check("640 × 360 px" in info and "Duration" in info and "0:20" in info, info)
    page.keyboard.press("i")
    # Paused: the controls must stay up; playing: they auto-hide.
    page.mouse.move(400, 300)
    page.clock.run_for(5000)
    check("idle" not in page.get_attribute("#viewer", "class"), "controls stay while paused")
    page.click("#vc-play")
    wait_until(page, f"!{PLAYER}.paused")
    page.mouse.move(420, 320)
    page.clock.run_for(5000)
    wait_until(page, "document.getElementById('viewer').classList.contains('idle')", message="never auto-hid")
    page.screenshot(path=str(SHOTS / "05-video-idle.png"))
    page.mouse.move(400, 300)
    page.screenshot(path=str(SHOTS / "06-video-controls.png"))
    # Preferences are remembered.
    prefs = page.evaluate("JSON.parse(localStorage.getItem('pyxis.player.v1'))")
    check(prefs["speed"] == 1.5 and prefs["loop"] is True, f"prefs saved: {prefs}")
    # F, then Esc one step at a time: fullscreen, then close.
    page.keyboard.press("f")
    wait_until(page, "window.__mock.fullscreen === true")
    page.keyboard.press("Escape")
    wait_until(page, "window.__mock.fullscreen === false")
    check(visible(page, "#viewer"), "first Esc only leaves fullscreen")
    page.keyboard.press("Escape")
    check(not visible(page, "#viewer"), "second Esc closes")
    check(page.evaluate(f"{PLAYER}.classList.contains('hidden')"), "hidden at once on close")
    released(page, "close")
    # Reopening uses the remembered speed.
    open_card(page, "sample.webm")
    video_ready(page)
    check(page.evaluate(f"{PLAYER}.playbackRate") == 1.5, "speed remembered")


@video_scenario
def video_mixed_navigation_and_images_only_slideshow(page):
    open_clips(page)
    open_card(page, "a-still.png")
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "1 / 5", f"viewer list has images AND videos: {text(page, '#viewer-counter')}")
    check(page.locator("#filmstrip .film").count() == 5, "filmstrip has every item")
    check(page.locator("#filmstrip .film-video").count() == 4, "videos get a play tile in the filmstrip")
    page.keyboard.press("ArrowRight")  # -> broken.webm (fails), arrows still navigate
    wait_until(page, "!document.getElementById('viewer-error').classList.contains('hidden')")
    page.keyboard.press("ArrowRight")  # -> old.avi
    wait_until(page, "document.getElementById('viewer-name').textContent === 'old.avi'")
    page.keyboard.press("PageDown")  # -> sample.webm
    video_ready(page)
    check(text(page, "#viewer-counter") == "4 / 5", "PageDown = next file")
    page.keyboard.press("Home")  # in a video, Home = start of the video, not first file
    check(text(page, "#viewer-counter") == "4 / 5", "Home stays on the video")
    page.keyboard.press("PageUp")
    page.keyboard.press("PageUp")
    page.keyboard.press("PageUp")
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "1 / 5", "back on the image")
    check("video-mode" not in page.get_attribute("#viewer", "class"), "image mode again")
    released(page, "leaving it for an image")
    page.keyboard.press(" ")  # slideshow from the viewer: images only
    page.wait_for_selector("#ss-controls:not(.hidden)")
    check(text(page, "#viewer-counter") == "1 / 1", f"slideshow skips videos: {text(page, '#viewer-counter')}")
    page.mouse.move(300, 300)
    page.click("#ss-exit")


@video_scenario
def video_error_states(page):
    open_clips(page)
    cases = [
        ("broken.webm", "integrity check", None),
        ("old.avi", "can't stream this file type", None),
        ("weird.mp4", "Can't play this format", "sudo pacman -S gst-libav gst-plugins-bad gst-plugins-good"),
    ]
    for name, title, detail in cases:
        open_card(page, name)
        wait_until(page, "!document.getElementById('viewer-error').classList.contains('hidden')",
                   timeout=10, message=f"{name}: no error shown")
        got = text(page, "#viewer-error-title")
        check(title in got, f"{name}: title {got!r}")
        if detail:
            check(detail in text(page, "#viewer-error-detail"), f"{name}: detail {text(page, '#viewer-error-detail')}")
        check(not visible(page, "#player") and not visible(page, "#vc"), f"{name}: player hidden on error")
        released(page, f"{name}: broken source dropped")
        if name == "weird.mp4":
            page.screenshot(path=str(SHOTS / "07-video-unsupported.png"))
        page.keyboard.press("Escape")


@video_scenario
def video_end_stops_unless_loop_is_on(page):
    """The element itself ALWAYS loops (that keeps WebKitGTK from copying the
    decrypted video into a temp file, see video.js); our Loop setting decides
    whether playback goes on after the end."""
    open_clips(page)
    open_card(page, "sample.webm")
    video_ready(page)
    check(page.evaluate(f"{PLAYER}.loop"), "element loops even with Loop off")
    check(page.get_attribute("#vc-loop", "aria-pressed") == "false", "Loop setting off")
    wait_until(page, f"!{PLAYER}.paused && {PLAYER}.currentTime > 0.2", timeout=10)
    page.evaluate(f"{PLAYER}.currentTime = {PLAYER}.duration - 0.4")  # like reaching the end
    wait_until(page, f"{PLAYER}.paused && {PLAYER}.currentTime < 1", timeout=10,
               message="Loop off: should stop at the start after the end")
    # Loop on: it plays on from the start.
    page.click("#vc-loop")
    page.click("#vc-play")
    wait_until(page, f"!{PLAYER}.paused")
    page.evaluate(f"{PLAYER}.currentTime = {PLAYER}.duration - 0.4")
    wait_until(page, f"{PLAYER}.currentTime > 0.3 && {PLAYER}.currentTime < 5 && !{PLAYER}.paused", timeout=10,
               message="Loop on: should keep playing from the start")
    # Our own seeks to the very end don't count as "wrapped around".
    page.keyboard.press("Home")
    check(not page.evaluate(f"{PLAYER}.paused"), "Home doesn't pause")


@video_scenario
def lock_during_playback_releases_video(page):
    open_clips(page)
    open_card(page, "sample.webm")
    video_ready(page)
    wait_until(page, f"{PLAYER}.currentTime > 0.2", timeout=10, message="never played")
    old_token = page.evaluate("window.__mock.videoToken")
    page.click("#v-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(page.evaluate(f"{PLAYER}.classList.contains('hidden')"), "hidden at once on lock")
    released(page, "lock")
    n = len(VIDEO_URLS)
    time.sleep(1.0)
    page.clock.run_for(10_000)
    check(len(VIDEO_URLS) == n, "no video requests after lock")
    # Unlock again: a NEW token is used.
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Family", "Clips")
    open_card(page, "sample.webm")
    video_ready(page)
    new_token = page.evaluate("window.__mock.videoToken")
    check(new_token != old_token and f"/loop/{new_token}/" in VIDEO_URLS[-1], "fresh token after unlock")


# ---- App polish: remembered vault, settings, passwords, rekey, drop, auto-lock ----


def mock_calls(page, cmd):
    return [c for c in page.evaluate("window.__mock.calls") if c["cmd"] == cmd]


def open_settings(page):
    # A phone opens Settings from the bottom navigation (mobile.js).
    page.click("#m-nav-settings" if is_phone(page) else "#btn-settings")
    page.wait_for_selector("#settings-dialog[open]")


def is_phone(page):
    return page.evaluate("document.documentElement.dataset.platform === 'android'")


def phone_view(page, mode):
    """Grid or list on a phone: in the "Sort and view" sheet (mobile.js)."""
    page.click("#m-view")
    page.wait_for_selector("#m-view-sheet[open]")
    page.click(f"#view-{mode}")
    page.click("#m-view-sheet .m-sheet-close")
    page.wait_for_selector("#m-view-sheet", state="hidden")


def phone_import(page, label="Add files…"):
    """An import on a phone: the round Import button, then the sheet's entry."""
    page.click("#m-fab")
    page.wait_for_selector("#m-import-sheet[open]")
    page.locator("#m-import-sheet .m-sheet-item", has_text=label).click()
    page.wait_for_selector("#m-import-sheet", state="hidden")


@scenario
def remember_last_vault(page):
    check(not visible(page, "#last-vault"), "nothing remembered on first start")
    unlock(page)
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    wait_until(page, "!document.getElementById('last-vault').classList.contains('hidden')",
               message="the remembered vault is offered after lock")
    check(text(page, "#btn-last-vault") == "Unlock test-vault", text(page, "#btn-last-vault"))
    check("/home/user/test-vault" in text(page, "#last-vault-path"), "path shown")
    # Survives a restart (Rust's settings file; the mock keeps it in sessionStorage).
    page.reload()
    wait_until(page, "!document.getElementById('last-vault').classList.contains('hidden')",
               message="remembered after restart")
    check(page.evaluate("localStorage.length") == 0 or
          all("test-vault" not in (page.evaluate(f"localStorage.getItem(localStorage.key({i}))") or "")
              for i in range(page.evaluate("localStorage.length"))),
          "the path is never in the page's own storage")
    page.click("#btn-last-vault")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(mock_calls(page, "open_last_vault")[-1]["args"] == {}, "the page sends no path")
    check(text(page, "#password-folder") == "/home/user/test-vault", "folder shown")
    page.fill("#password", PASSWORD)
    page.keyboard.press("Enter")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    # Move… copies it elsewhere (Rust asks where); the remembered path follows.
    page.evaluate("window.__mock.pickedFolder = '/media/usb'")
    page.click("#btn-move-vault")
    wait_until(page, "document.getElementById('start-note').textContent.startsWith('Moved to')", message="moved")
    check(text(page, "#start-note") == "Moved to /media/usb.", text(page, "#start-note"))
    wait_until(page, "document.getElementById('last-vault-path').textContent.includes('/media/usb/test-vault')",
               message="remembered path follows the move")
    # A moved folder gives a clear message.
    page.evaluate("window.__mock.lastVaultMissing = true")
    page.click("#btn-last-vault")
    wait_until(page, "document.getElementById('start-error').textContent.includes('isn\\'t there')",
               message="missing folder explained")
    # Forget clears it.
    page.click("#btn-forget-vault")
    wait_until(page, "document.getElementById('last-vault').classList.contains('hidden')", message="forgotten")
    check(page.evaluate("window.__mock.config().lastVault") is None, "cleared in the settings file")
    check("Forgotten" in text(page, "#start-note"), "confirmation shown")


@scenario
def settings_panel_persists_and_keyboard(page):
    unlock(page)
    open_settings(page)
    check(page.evaluate("document.activeElement.id") == "set-autolock", "focus starts in the panel")
    check(page.input_value("#set-autolock") == "15", "default auto-lock 15 min")
    check(not page.is_checked("#set-lock-hidden") and not page.is_checked("#set-playback"), "defaults off")
    check(page.is_checked("#set-remember"), "remember on by default")
    wait_until(page, "document.getElementById('about-list').textContent.includes('Argon2id')", message="about")
    about = text(page, "#about-list")
    for part in ("0.1.0", "MIT OR Apache-2.0", "AES-256-GCM", "64 MiB", "8 characters"):
        check(part in about, f"about shows {part}: {about}")
    page.select_option("#set-autolock", "5")
    page.check("#set-lock-hidden")
    page.check("#set-playback")
    wait_until(page, "window.__mock.config().playbackKeepsUnlocked === true", message="saved")
    saved = mock_calls(page, "save_settings")[-1]["args"]["settings"]
    check(sorted(saved) == ["autoLockMinutes", "containerGrow", "lockWhenHidden", "playbackKeepsUnlocked", "rememberLastVault",
                            "wipeAfterImport"],
          f"only the expected settings are sent: {saved}")
    check(saved["wipeAfterImport"] is False, f"delete originals is off by default: {saved}")
    # Turning "remember" off forgets the folder at once.
    page.uncheck("#set-remember")
    wait_until(page, "window.__mock.config().lastVault === null", message="remember off clears the path")
    check("No folder remembered" in text(page, "#set-remembered"), "panel updated")
    # Esc closes the panel and gives focus back to the gear button.
    page.keyboard.press("Escape")
    wait_until(page, "!document.getElementById('settings-dialog').open", message="Esc closes")
    check(page.evaluate("document.activeElement.id") == "btn-settings", "focus back on the gear")
    # Backspace in the panel must not navigate the browser behind it.
    open_folder(page, "Family")
    open_settings(page)
    page.keyboard.press("Backspace")
    check("Family" in text(page, "#breadcrumbs"), "Backspace ignored while a dialog is open")
    page.keyboard.press("Escape")
    # Restart: the choices are back.
    page.reload()
    unlock(page)
    open_settings(page)
    check(page.input_value("#set-autolock") == "5", "auto-lock restored")
    check(page.is_checked("#set-lock-hidden") and page.is_checked("#set-playback"), "toggles restored")
    check(not page.is_checked("#set-remember"), "remember off restored")
    # The slideshow pointer opens the slideshow's own settings.
    page.click("#set-slideshow")
    page.wait_for_selector("#ss-dialog[open]")
    check(not page.evaluate("document.getElementById('settings-dialog').open"), "one dialog at a time")
    page.click("#ss-cancel")


@scenario
def change_password_dialog(page):
    unlock(page)
    open_settings(page)
    page.click("#set-change-password")
    page.wait_for_selector("#pw-dialog[open]")
    check(page.evaluate("document.activeElement.id") == "pw-current", "focus on current password")
    check(not page.is_checked("#pw-also-rekey"), "'also rekey' is off by default")
    check("only changes the lock on the master key" in text(page, "#pw-rekey-help"), "plain-language help")
    wait_until(page, "document.getElementById('pw-rekey-size').textContent.startsWith('This vault: ')",
               message="vault size shown")
    check("free now" in text(page, "#pw-rekey-size") and "several minutes" in text(page, "#pw-rekey-size"),
          text(page, "#pw-rekey-size"))

    def attempt(current, new, again):
        page.fill("#pw-current", current)
        page.fill("#pw-new", new)
        page.fill("#pw-confirm", again)
        page.keyboard.press("Enter")  # Enter submits

    attempt(PASSWORD, "short", "short")
    check("at least 8" in text(page, "#pw-error"), "too short")
    check(page.evaluate("document.getElementById('pw-meter').value") == 0, "meter at 0 for too short")
    attempt(PASSWORD, "a much longer one", "a much longer onE")
    check("don't match" in text(page, "#pw-error"), "mismatch")
    check(page.evaluate("document.activeElement.id") == "pw-confirm", "focus on the field to fix")
    check(not mock_calls(page, "change_password"), "nothing sent for form errors")
    attempt("not it", "a much longer one", "a much longer one")
    wait_until(page, "document.getElementById('pw-error').textContent.includes('current password is wrong')",
               message="wrong current password")
    check(page.input_value("#pw-current") == "", "wrong current password is cleared")
    check(page.evaluate("document.getElementById('pw-meter').value") >= 2, "strength meter moves")
    page.fill("#pw-current", PASSWORD)
    page.keyboard.press("Enter")
    page.wait_for_selector("#pw-done:not(.hidden)")
    check(text(page, "#pw-done-title") == "Password changed. Your vault now opens with the new password.",
          text(page, "#pw-done-title"))
    check("as expected" in text(page, "#pw-done-text") and "OLD" not in text(page, "#pw-done-text"),
          "calm wording")
    check(page.evaluate("window.__mock.rekeys ?? 0") == 0, "no rekey when the box is unchecked")
    check(visible(page, "#pw-rekey"), "Rekey is suggested after success")
    for field in ("#pw-current", "#pw-new", "#pw-confirm"):
        check(page.input_value(field) == "", f"{field} wiped after success")
    check(page.evaluate("window.__mock.password") == "a much longer one", "password changed")
    page.click("#pw-cancel")  # "Done"
    # Esc also wipes typed passwords.
    open_settings(page)
    page.click("#set-change-password")
    page.fill("#pw-current", "typed but abandoned")
    page.keyboard.press("Escape")
    wait_until(page, "!document.getElementById('pw-dialog').open", message="Esc closes")
    wait_until(page, "document.getElementById('pw-current').value === ''", message="fields wiped on Esc")
    # The new password unlocks; the old one doesn't.
    page.click("#btn-lock")
    page.click("#btn-last-vault")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    wait_until(page, "document.getElementById('password-error').textContent.includes('Wrong')", message="old pw")
    page.fill("#password", "a much longer one")
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")


def change_password_with_rekey(page, current, new):
    open_settings(page)
    page.click("#set-change-password")
    page.wait_for_selector("#pw-dialog[open]")
    page.fill("#pw-current", current)
    page.fill("#pw-new", new)
    page.fill("#pw-confirm", new)
    page.check("#pw-also-rekey")
    page.click("#pw-submit")


@scenario
def change_password_then_rekey(page):
    unlock(page)
    page.evaluate("window.__mock.rekeyStepMs = 60")
    # Checked: the password changes, then the rekey runs with progress.
    change_password_with_rekey(page, PASSWORD, "brand new password")
    page.wait_for_selector("#progress-box:not(.hidden)")
    check(not page.evaluate("document.getElementById('pw-dialog').open"), "dialog closed for the progress")
    wait_until(page, "document.getElementById('progress-label').textContent.includes('Rekey')",
               message="rekey progress shown")
    check(page.locator("#btn-lock").is_disabled(), "Lock disabled during the rekey")
    call = mock_calls(page, "rekey_vault")[-1]
    check(call["args"] == {"password": "brand new password"}, "the rekey uses the NEW password")
    check(page.evaluate("window.__mock.password") == "brand new password", "password changed first")
    wait_until(page, "document.getElementById('vault-message').textContent.startsWith("
                     "'Password changed and the vault key replaced.')", message="combined success message")
    check("nothing you add from now on" in text(page, "#vault-message"), text(page, "#vault-message"))
    check(page.evaluate("window.__mock.rekeys") == 1, "rekeyed")
    for field in ("#pw-current", "#pw-new", "#pw-confirm"):
        check(page.input_value(field) == "", f"{field} wiped")
    # Checked, then Cancel during the rekey: the password change stands.
    change_password_with_rekey(page, "brand new password", "another new password")
    page.wait_for_selector("#progress-box:not(.hidden)")
    wait_until(page, "!document.getElementById('btn-cancel').disabled && "
                     "document.getElementById('progress-label').textContent.includes('re-encrypting')",
               message="cancellable rekey running")
    page.click("#btn-cancel")
    wait_until(page, "document.getElementById('vault-message').textContent.startsWith("
                     "'Your password WAS changed.')", message="cancel message after a password change")
    msg = text(page, "#vault-message")
    check("cancelled" in msg and "Rekey later from Settings" in msg, msg)
    check(page.evaluate("window.__mock.password") == "another new password", "password still changed")
    check(page.evaluate("window.__mock.rekeys") == 1, "no second rekey")
    # A rekey that fails also says the password changed.
    page.evaluate("window.__mock.rekeyFails = 'The rekey stopped: disk full.'")
    change_password_with_rekey(page, "another new password", "third new password")
    wait_until(page, "document.getElementById('vault-message').textContent.startsWith("
                     "'Your password WAS changed. The key replacement was not completed: The rekey stopped')",
               message="failure message after a password change")
    check(not page.locator("#btn-lock").is_disabled(), "Lock usable again")
    # The size hint warns when the disk is too full.
    page.evaluate("window.__mock.freeBytes = 10")
    open_settings(page)
    page.click("#set-rekey")
    wait_until(page, "document.getElementById('rekey-size').textContent.includes('not enough')",
               message="low disk space warned")
    check(page.evaluate("document.getElementById('rekey-size').classList.contains('error')"), "shown as a warning")
    page.keyboard.press("Escape")


def start_rekey(page, password=PASSWORD):
    open_settings(page)
    page.click("#set-rekey")
    page.wait_for_selector("#rekey-dialog[open]")
    page.fill("#rekey-password", password)
    page.click("#rekey-start")


@scenario
def rekey_progress_and_cancel_rule(page):
    unlock(page)
    page.evaluate("window.__mock.rekeyStepMs = 60")
    # Wrong password: nothing happens.
    start_rekey(page, "nope")
    # A failure is an error: it shows in the red alert box, not the status line.
    wait_until(page, "document.getElementById('vault-alert').textContent.includes('Wrong password')",
               message="wrong password reported")
    check(visible(page, "#vault-alert"), "the alert box is shown")
    check(page.input_value("#rekey-password") == "", "password field wiped")
    wait_until(page, "document.querySelectorAll('#grid .card, #file-rows tr').length > 0", message="list back")
    # Cancel before the commit rolls back.
    start_rekey(page)
    page.wait_for_selector("#progress-box:not(.hidden)")
    wait_until(page, "document.getElementById('progress-label').textContent.includes('re-encrypting')",
               message="rekey progress shown")
    check(page.locator("#btn-lock").is_disabled(), "Lock disabled during rekey")
    check(page.locator("#btn-settings").is_disabled(), "Settings disabled during rekey")
    check(page.locator("#grid .card").count() == 0, "names hidden during rekey")
    check(not page.locator("#btn-cancel").is_disabled(), "Cancel allowed before the commit")
    page.click("#btn-cancel")
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Nothing was changed')",
               message="cancel rolls back")
    check(not page.locator("#btn-lock").is_disabled(), "Lock enabled again")
    check(page.evaluate("window.__mock.rekeys ?? 0") == 0, "no rekey happened")
    # After the commit: Cancel is disabled and it finishes.
    page.evaluate("window.__mock.rekeyCommitAt = 3")
    start_rekey(page)
    wait_until(page, "document.getElementById('btn-cancel').disabled", message="cancel disabled after commit")
    check("can't be cancelled" in text(page, "#progress-label"), "explained")
    page.locator("#btn-lock").click(force=True)  # disabled: does nothing
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Rekey done')",
               message="rekey finished")
    check(visible(page, "#screen-vault"), "still unlocked after the rekey")
    check(page.evaluate("window.__mock.rekeys") == 1, "rekeyed once")
    wait_until(page, "document.querySelectorAll('#grid .card, #file-rows tr').length > 0", message="list back")
    # Auto-lock never fires during a rekey (it counts as activity).
    page.evaluate("window.__mock.rekeyCommitAt = 0; window.__mock.rekeySteps = 100000; window.__mock.rekeyStepMs = 1000")
    start_rekey(page)
    page.wait_for_selector("#progress-box:not(.hidden)")
    page.clock.run_for(20 * 60 * 1000)
    check(visible(page, "#screen-vault"), "no auto-lock during a rekey")
    check(page.evaluate("window.__mock.rekeying"), "the rekey is still running after 20 minutes")
    page.evaluate("window.__mock.rekeySteps = 0")  # let it finish
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Rekey done')",
               message="third rekey finished")


@scenario
def drag_and_drop_import(page):
    # Locked: the overlay says so and nothing is kept.
    page.evaluate("window.__mock.dragEnter(2)")
    check(visible(page, "#drop-overlay") and "Unlock a vault first" in text(page, "#drop-text"), "refused overlay")
    page.evaluate("window.__mock.drop(['a.jpg', 'b.jpg'])")
    check(not visible(page, "#drop-overlay"), "overlay hidden after drop")
    check("Unlock a vault first" in text(page, "#start-error"), "explained on the start screen")
    check(page.evaluate("window.__mock.dropped") is None, "nothing kept while locked")
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Family")
    page.evaluate("window.__mock.dragEnter(3)")
    check(visible(page, "#drop-overlay"), "overlay shown")
    check("3 items" in text(page, "#drop-text") and "Family" in text(page, "#drop-text"), text(page, "#drop-text"))
    page.evaluate("window.__mock.dragLeave()")
    check(not visible(page, "#drop-overlay"), "overlay hidden on leave")
    page.evaluate("window.__mock.dragEnter(3)")
    page.evaluate("window.__mock.drop(['beach.jpg', 'Trip/day1.jpg', 'Trip/Sub/day2.jpg'])")
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Added 3')", message="imported")
    call = mock_calls(page, "import_dropped")[-1]
    check(call["args"] == {"prefix": "Family", "wipe": False}, f"only the prefix is sent: {call}")
    names = page.evaluate("window.__mock.entries.map(e => e.name)")
    check("Family/Trip/Sub/day2.jpg" in names, "nested folders kept")
    check("beach.jpg" in page.locator(".card.file .card-label").all_inner_texts(), "listed")
    folders = page.locator(".card.folder").all_inner_texts()
    check(any("Trip" in c for c in folders), f"dropped folder listed: {folders}")
    # A drop while busy is refused politely (the import is not started twice).
    page.click("#btn-add-folder")
    page.wait_for_selector("#progress-box:not(.hidden)")
    page.evaluate("window.__mock.drop(['late.jpg'])")
    check("Busy" in text(page, "#vault-message"), "busy message")
    page.click("#btn-cancel")
    wait_until(page, "!document.getElementById('btn-add').disabled")


# ---- Delete originals after import (best-effort wipe) ---------------------------

WIPE_WARNING = ("On SSDs, journaling or copy-on-write filesystems (btrfs, ZFS, NTFS, ext4 journal), "
                "snapshots, backups, cloud sync and trash folders can keep copies. "
                "For strong protection use full-disk encryption.")


def vault_msg(page):
    return text(page, "#vault-message")


# The result of an operation shows ONCE: in the Undo toast when it can be
# undone (an instant move or rename), otherwise in the status line. Tests
# that wait for "Moved 2 files" don't care which, so they look at both.
RESULT_TEXT_JS = ("(document.getElementById('vault-message').textContent + ' ' + "
                  "(document.getElementById('undo-toast').classList.contains('hidden') ? '' : "
                  "document.getElementById('undo-text').textContent))")


def result_text(page):
    return page.evaluate(RESULT_TEXT_JS)


def wait_msg(page, part, what):
    wait_until(page, f"{RESULT_TEXT_JS}.includes({part!r})", message=what)


def wipe_dialog_open(page):
    page.wait_for_selector("#wipe-dialog[open]")
    return page.evaluate("document.activeElement.id")


def set_wipe_setting(page, on):
    """Settings → Import → "Delete originals after import" (the only switch)."""
    open_settings(page)
    if on:
        page.check("#set-wipe")
    else:
        page.uncheck("#set-wipe")
    wait_until(page, f"window.__mock.config().wipeAfterImport === {'true' if on else 'false'}", message="setting saved")
    page.keyboard.press("Escape")


@scenario
def wipe_checkbox_dialog_and_summary(page):
    unlock(page)
    page.click("#view-grid")
    # The dangerous option is NOT in the main toolbar any more (report H6).
    check(page.locator("#import-wipe").count() == 0, "no wipe checkbox in the toolbar")
    check(not visible(page, "#wipe-pill"), "no wipe sign while the setting is off")
    # Settings → Import turns it on (saved like the other settings).
    open_settings(page)
    check(not page.is_checked("#set-wipe"), "setting off by default")
    page.keyboard.press("Escape")
    set_wipe_setting(page, True)
    check(visible(page, "#wipe-pill") and text(page, "#wipe-pill") == "Wipe originals: ON", "red sign shown")
    # ...and after a restart.
    page.reload()
    unlock(page)
    page.click("#view-grid")
    check(visible(page, "#wipe-pill"), "sign shown from the saved setting")
    # The sign opens Settings (where it can be turned off).
    page.click("#wipe-pill")
    page.wait_for_selector("#settings-dialog[open]")
    check(page.is_checked("#set-wipe"), "Settings shows it on")
    page.keyboard.press("Escape")

    # The dialog: count, exact warning, Cancel focused. Enter = Cancel.
    page.click("#btn-add-folder")
    focused = wipe_dialog_open(page)
    check(focused == "wipe-cancel", f"Cancel has the focus, not {focused}")
    check("3 files" in text(page, "#wipe-text"), text(page, "#wipe-text"))
    check(text(page, "#wipe-warning") == WIPE_WARNING, text(page, "#wipe-warning"))
    before = page.evaluate("window.__mock.entries.length")
    page.keyboard.press("Enter")
    wait_msg(page, "Nothing was imported or deleted", "cancel explained")
    check(page.evaluate("window.__mock.discardedImports") == 1, "the waiting list was dropped")
    check(page.evaluate("window.__mock.entries.length") == before, "nothing imported")
    check(page.evaluate("window.__mock.wipedOriginals.length") == 0, "nothing wiped")
    check(not mock_calls(page, "confirm_import"), "never confirmed")

    # Confirm: one original "changed during the import" is kept and reported.
    page.evaluate("window.__mock.changedOriginals = ['Imported/b.jpg']")
    page.click("#btn-add-folder")
    wipe_dialog_open(page)
    page.click("#wipe-ok")
    wait_msg(page, "Deleted 2 originals", "wipe summary")
    msg = vault_msg(page)
    check("Added 3 files" in msg and "kept 1" in msg and "changed during the import" in msg, msg)
    check(page.evaluate("window.__mock.wipedOriginals") == ["Imported/a.jpg", "Imported/c.jpg"], "changed file kept")
    call = mock_calls(page, "confirm_import")[-1]["args"]
    check(sorted(call) == ["token", "wipe"] and call["wipe"] is True, f"no paths sent: {call}")
    for cmd in ("add_folder", "add_files", "import_dropped", "confirm_import", "discard_import"):
        for c in mock_calls(page, cmd):
            check(not any("/" in str(v) and k != "prefix" for k, v in c["args"].items()), f"path-free: {c}")

    # "Import, keep originals": imports, wipes nothing.
    page.click("#btn-add")
    wipe_dialog_open(page)
    page.click("#wipe-keep")
    wait_msg(page, "Added 1 file.", "imported")
    check("Deleted" not in vault_msg(page), vault_msg(page))
    check(len(page.evaluate("window.__mock.wipedOriginals")) == 2, "nothing more wiped")

    # Setting off: imports never ask and never delete; the sign goes away.
    set_wipe_setting(page, False)
    check(not visible(page, "#wipe-pill"), "sign hidden again")
    page.click("#btn-add")
    wait_msg(page, "Added 1", "plain import")
    check(not page.evaluate("document.getElementById('wipe-dialog').open"), "no dialog when the setting is off")
    check(mock_calls(page, "add_files")[-1]["args"]["wipe"] is False, "wipe: false sent")


@scenario
def wipe_cancel_keeps_originals(page):
    page.evaluate("window.__mock.setConfig({wipeAfterImport: true})")
    page.reload()
    unlock(page)
    page.click("#view-grid")
    page.evaluate("window.__mock.importStepMs = 150; window.__mock.folderFiles = ['F/1', 'F/2', 'F/3', 'F/4', 'F/5']")
    # Cancel during the import: nothing at all is wiped.
    page.click("#btn-add-folder")
    wipe_dialog_open(page)
    page.click("#wipe-ok")
    wait_until(page, "document.getElementById('progress-label').textContent.includes('Encrypting [2/5]')",
               message="importing")
    page.click("#btn-cancel")
    wait_msg(page, "Cancelled", "cancelled")
    msg = vault_msg(page)
    check("Deleted 0 originals" in msg and "kept 5" in msg and "nothing was deleted" in msg, msg)
    check(page.evaluate("window.__mock.wipedOriginals.length") == 0, "no original wiped")
    # Cancel during the wipe phase: stops between files, the rest is kept.
    page.click("#btn-add-folder")
    wipe_dialog_open(page)
    page.click("#wipe-ok")
    wait_until(page, "document.getElementById('progress-label').textContent.includes('Deleting originals [2/5]')",
               message="wipe phase shows progress")
    check(not page.locator("#btn-cancel").is_disabled(), "Cancel works in the wipe phase")
    page.click("#btn-cancel")
    wait_msg(page, "Cancelled", "cancelled in the wipe phase")
    wiped = page.evaluate("window.__mock.wipedOriginals.length")
    check(1 <= wiped < 5, f"stopped between files: {wiped} wiped")
    check(f"kept {5 - wiped}" in vault_msg(page), vault_msg(page))


@scenario
def wipe_after_drag_and_drop(page):
    page.evaluate("window.__mock.setConfig({wipeAfterImport: true})")
    page.reload()
    unlock(page)
    page.click("#view-grid")
    page.evaluate("window.__mock.dragEnter(2)")
    page.evaluate("window.__mock.drop(['x.jpg', 'Trip/y.jpg'])")
    wipe_dialog_open(page)
    check("2 files" in text(page, "#wipe-text"), text(page, "#wipe-text"))
    check(mock_calls(page, "import_dropped")[-1]["args"] == {"prefix": "", "wipe": True}, "only prefix + flag")
    page.click("#wipe-ok")
    wait_msg(page, "Deleted 2 originals", "dropped originals wiped")
    # A waiting import is forgotten on Lock.
    page.evaluate("window.__mock.drop(['z.jpg'])")
    wipe_dialog_open(page)
    page.evaluate("window.__TAURI__.core.invoke('lock')")
    check(page.evaluate("window.__mock.pendingImport") is None, "Lock forgets the waiting list")


@scenario
def auto_lock_fires_after_idle_with_warning(page):
    unlock(page)
    page.click("#btn-slideshow")
    page.wait_for_selector("#ss-controls:not(.hidden)")
    # 15 minutes is the default; 30 s before, a warning appears.
    page.clock.run_for(15 * 60 * 1000 - 25_000)
    wait_until(page, "!document.getElementById('autolock-toast').classList.contains('hidden')",
               message="warning toast shown")
    check("locking in 0:" in text(page, "#autolock-text"), text(page, "#autolock-text"))
    # Any input cancels the countdown...
    page.keyboard.press("Shift")
    check(not visible(page, "#autolock-toast"), "activity hides the warning")
    page.clock.run_for(60_000)
    check(visible(page, "#viewer"), "activity restarted the countdown")
    # ...and a playing slideshow does NOT keep the vault open by default.
    page.clock.run_for(15 * 60 * 1000)
    wait_until(page, "!document.getElementById('screen-start').classList.contains('hidden')",
               message="auto-locked")
    check(not visible(page, "#viewer"), "playback stopped and viewer closed")
    check(page.evaluate("window.__mock.unlocked") is False, "Rust lock was called")
    check("Locked automatically after 15 minutes" in text(page, "#start-note"), "reason shown")


@scenario
def auto_lock_options_playback_and_hidden(page):
    page.evaluate("window.__mock.setConfig({autoLockMinutes: 1, playbackKeepsUnlocked: true, lockWhenHidden: true})")
    # A looping slideshow, so it is still playing after 5 minutes.
    page.evaluate("localStorage.setItem('pyxis.slideshow.v1', JSON.stringify({loop: true}))")
    page.reload()
    unlock(page)
    # Playback keeps it unlocked when the setting says so.
    page.click("#btn-slideshow")
    page.wait_for_selector("#ss-controls:not(.hidden)")
    page.clock.run_for(5 * 60 * 1000)
    check(visible(page, "#viewer"), "playing slideshow keeps the vault unlocked when chosen")
    page.keyboard.press("Escape")  # leaves the slideshow
    page.clock.run_for(65_000)
    wait_until(page, "!document.getElementById('screen-start').classList.contains('hidden')",
               message="1-minute auto-lock")
    # Hidden window: Rust's "window-hidden" event locks at once.
    unlock(page)
    page.evaluate("window.__mock.emit('window-hidden', null)")
    wait_until(page, "!document.getElementById('screen-start').classList.contains('hidden')",
               message="locked when hidden")
    check("hidden" in text(page, "#start-note"), "reason shown")
    # Off means never.
    page.evaluate("window.__mock.setConfig({autoLockMinutes: 0, lockWhenHidden: false})")
    page.reload()
    unlock(page)
    page.evaluate("window.__mock.emit('window-hidden', null)")
    page.clock.run_for(60 * 60 * 1000)
    check(visible(page, "#screen-vault"), "auto-lock off stays unlocked")


@scenario
def small_window_layout_and_strength_meter(page):
    page.set_viewport_size({"width": 400, "height": 640})
    page.evaluate("window.__mock.pickKind = 'empty'")
    page.click("#btn-new")
    page.wait_for_selector("#create-strength:not(.hidden)")
    page.fill("#password", "abc")
    check("at least 8" in text(page, "#create-strength-hint"), "too-short hint on create")
    page.fill("#password", "correct horse battery staple")
    check(text(page, "#create-strength-label") == "Strong", text(page, "#create-strength-label"))
    page.fill("#password-confirm", "correct horse battery staple")
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    box = page.evaluate("(() => { const r = document.getElementById('btn-lock').getBoundingClientRect();"
                        " return {right: r.right, top: r.top, w: innerWidth}; })()")
    check(box["w"] - box["right"] < 40 and box["top"] < 40, f"Lock stays top-right at 400px: {box}")
    wide = page.evaluate("""[...document.querySelectorAll('#screen-vault *')]
        .filter(e => {
            if (e.getBoundingClientRect().right <= innerWidth + 1 || !e.offsetParent) return false;
            let p = e.parentElement;
            while (p && p.id !== 'screen-vault') {
                const s = getComputedStyle(p);
                if ((s.overflowX === 'hidden' || s.overflowX === 'clip') && p.getBoundingClientRect().right <= innerWidth + 1) return false;
                p = p.parentElement;
            }
            return true;
        })
        .map(e => e.id || e.className || e.tagName).slice(0, 8)""")
    check(not wide, f"no sideways scrolling at 400px; too wide: {wide}")
    open_settings(page)
    check(page.evaluate("document.getElementById('settings-dialog').getBoundingClientRect().width <= innerWidth"),
          "settings fit a small window")
    page.screenshot(path=str(SHOTS / "settings-small.png"))
    page.keyboard.press("Escape")


# ---- File manager (filemanager.js, fm.js; mock of src/files.rs) -----------------------


def card(page, name):
    """The grid card whose label is exactly `name`."""
    return page.locator(".card").filter(
        has=page.locator(".card-label", has_text=re.compile(f"^{re.escape(name)}$")))


def id_of(page, name):
    return page.evaluate(f"window.__mock.entries.find(e => e.name === {json.dumps(name)})?.id ?? null")


def names_in_mock(page):
    return page.evaluate("window.__mock.entries.map(e => e.name)")


def selected_count(page):
    return page.locator("#grid [aria-selected='true']").count()


def wait_message(page, part, timeout=5.0):
    wait_until(page, f"{RESULT_TEXT_JS}.includes({json.dumps(part)})",
               timeout=timeout, message=f"message with {part!r}; got {result_text(page)!r}")


@scenario
def fm_new_folder_and_rename(page):
    unlock(page)
    page.click("#view-grid")
    page.click("#btn-new-folder")
    page.wait_for_selector("#name-dialog[open]")
    check(page.locator("#name-ok").is_disabled(), "an empty name can't be created")
    for bad, why in (("a/b", "“/”"), ("..", "can't be used"), ("Docs", "already"), (".pyxis-folder", "reserved")):
        page.fill("#name-input", bad)
        check(why in text(page, "#name-error") and page.locator("#name-ok").is_disabled(),
              f"{bad!r} refused: {text(page, '#name-error')!r}")
    page.fill("#name-input", " Empty")
    check("space" in text(page, "#name-hint") and not page.locator("#name-ok").is_disabled(),
          "a leading space is allowed but pointed out (never trimmed silently)")
    page.fill("#name-input", "Empty")
    page.keyboard.press("Enter")
    wait_message(page, "Created the folder")
    check(mock_calls(page, "fm_mkdir")[-1]["args"] == {"path": "Empty"}, "only the vault name is sent")
    check("0 items" in card(page, "Empty").inner_text(), "the empty folder is listed")
    check(card(page, "Empty").get_attribute("aria-selected") == "true", "and selected")
    check(not any(".pyxis-folder" in n for n in page.locator(".card-label").all_inner_texts()), "marker hidden")
    open_folder(page, "Empty")
    check(visible(page, "#empty-note") and "This folder is empty" in text(page, "#empty-note"), "empty folder opens")
    page.keyboard.press("Backspace")

    # F2 on a file: the name without its extension is pre-selected.
    card(page, "notes.txt").click()
    check(selected_count(page) == 1, "plain click on a non-media file selects it")
    page.keyboard.press("F2")
    page.wait_for_selector("#name-dialog[open]")
    sel = page.evaluate("(() => { const i = document.getElementById('name-input');"
                        " return [i.value, i.selectionStart, i.selectionEnd]; })()")
    check(sel == ["notes.txt", 0, 5], f"stem selected: {sel}")
    page.fill("#name-input", "todo.txt")
    page.keyboard.press("Enter")
    wait_message(page, "Renamed “notes.txt” to “todo.txt”")
    call = mock_calls(page, "fm_apply")[-1]["args"]
    nid = id_of(page, "todo.txt")
    check(call["request"] == {"op": "rename", "items": [{"type": "entry", "id": nid}], "newName": "todo.txt"},
          f"rename request: {call}")
    check("mode" not in call, "the setting decides the mode")
    labels = page.locator(".card.file .card-label").all_inner_texts()
    check("todo.txt" in labels and "notes.txt" not in labels, f"renamed in the list: {labels}")
    check(visible(page, "#undo-toast"), "undo offered")
    page.screenshot(path=str(SHOTS / "fm-rename-undo.png"))
    page.click("#undo-btn")
    wait_message(page, "Put back 1 file")
    check("notes.txt" in page.locator(".card.file .card-label").all_inner_texts(), "undo restored the name")
    check(mock_calls(page, "fm_undo")[-1]["args"] == {"items": [{"id": nid, "name": "notes.txt"}]}, "undo by id")

    # A folder rename renames everything inside.
    page.keyboard.press("Escape")  # the undone file is still selected
    card(page, "Docs").locator(".card-main").click(modifiers=["Control"])
    page.keyboard.press("F2")
    page.wait_for_selector("#name-dialog[open]")
    page.fill("#name-input", "Papers")
    page.click("#name-ok")
    wait_message(page, "Renamed “Docs” to “Papers”")
    check("Papers/report.pdf" in names_in_mock(page), "folder renamed")


@scenario
def fm_selection_keyboard_and_context_menu(page):
    unlock(page)
    page.click("#view-grid")
    card(page, "notes.txt").click()
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    check(selected_count(page) == 2 and "2 selected" in text(page, "#fm-count"), "Ctrl+click adds")
    check(not visible(page, "#viewer"), "Ctrl+click on an image selects instead of opening")
    card(page, "Docs").locator(".card-main").click(modifiers=["Shift"])
    check(selected_count(page) == 6, f"Shift+click selects the range Docs..cover.png: {selected_count(page)}")
    card(page, "Weird").locator(".select-box").click()
    check(selected_count(page) == 5, "the tick box toggles one item")
    page.keyboard.press("Control+a")
    check(selected_count(page) == 8, "Ctrl+A selects everything shown")
    page.keyboard.press("Escape")
    check(selected_count(page) == 0 and not visible(page, "#fm-bar"), "Esc clears")

    # Regression: the tick boxes once lagged one click behind (the browser
    # undid our redraw of a cancelled checkbox click). Every box must always
    # match its card's aria-selected, right after each real click.
    def boxes_match():
        return page.evaluate(
            "[...document.querySelectorAll('#grid .card')].every(c => "
            "c.querySelector('.select-box').checked === (c.getAttribute('aria-selected') === 'true'))"
        )
    card(page, "notes.txt").hover()
    card(page, "notes.txt").locator(".select-box").click()
    check(card(page, "notes.txt").locator(".select-box").is_checked(), "first tick shows on its own box")
    check(boxes_match(), "boxes match after the first tick")
    card(page, "cover.png").hover()
    card(page, "cover.png").locator(".select-box").click()
    check(card(page, "cover.png").locator(".select-box").is_checked(), "second tick shows on the second box")
    check(boxes_match() and selected_count(page) == 2, "boxes match after the second tick")
    card(page, "cover.png").locator(".select-box").click()
    check(not card(page, "cover.png").locator(".select-box").is_checked(), "ticking again clears that box")
    check(boxes_match() and selected_count(page) == 1, "boxes match after un-ticking")
    page.keyboard.press("Escape")
    check(boxes_match() and selected_count(page) == 0, "Esc clears every box")

    # Arrow keys move the focus and the selection; Enter opens.
    card(page, "notes.txt").click()
    page.keyboard.press("Home")
    check(page.evaluate("document.activeElement.dataset.key") == "d:Broken", "Home focuses the first")
    page.keyboard.press("ArrowRight")
    page.keyboard.press("Shift+ArrowRight")
    check(selected_count(page) == 2, "Shift+→ extends")
    page.keyboard.press(" ")
    check(selected_count(page) == 1, "Space toggles the focused item")
    page.keyboard.press("ArrowLeft")
    page.keyboard.press("Enter")
    check(page.locator("#breadcrumbs .crumb").all_inner_texts() == ["Vault", "Docs"], "Enter opens a folder")
    page.keyboard.press("Backspace")

    # Context menu on an item: keyboard-usable, Esc gives the focus back.
    cover = id_of(page, "cover.png")
    card(page, "cover.png").click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    items = page.locator("#context-menu .menu-item").all_inner_texts()
    for want in ("Open", "Rename…", "Export…", "Cut", "Copy", "Duplicate", "Move to…", "Copy to…", "Delete…"):
        check(any(i.startswith(want) for i in items), f"menu has {want}: {items}")
    check(page.evaluate("document.activeElement.getAttribute('role')") == "menuitem", "focus in the menu")
    page.keyboard.press("ArrowDown")
    check("Rename" in page.evaluate("document.activeElement.textContent"), "↓ moves in the menu")
    page.screenshot(path=str(SHOTS / "fm-context-menu.png"))
    page.keyboard.press("Escape")
    check(not visible(page, "#context-menu"), "Esc closes the menu")
    check(page.evaluate("document.activeElement.dataset.key") == f"f:{cover}", "focus back on the item")
    # Shift+F10 opens it for the focused item; the background menu has New folder.
    page.keyboard.press("Shift+F10")
    page.wait_for_selector("#context-menu:not(.hidden)")
    page.keyboard.press("Escape")
    page.dispatch_event("#grid", "contextmenu")
    items = page.locator("#context-menu .menu-item").all_inner_texts()
    check(items[0].startswith("New folder") and page.locator("#context-menu .menu-item:disabled").count() == 1,
          f"background menu (Paste disabled): {items}")
    page.mouse.click(5, 5)
    check(not visible(page, "#context-menu"), "a click elsewhere closes the menu")


@scenario
def fm_cut_paste_drag_and_undo(page):
    unlock(page)
    page.click("#view-grid")
    a, b = id_of(page, "notes.txt"), id_of(page, "cover.png")
    card(page, "notes.txt").click()
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    page.keyboard.press("Control+x")
    check(page.locator("#grid .card.cut").count() == 2, "cut items are dimmed")
    check("Cut: 2 items" in text(page, "#fm-clip"), "clipboard shown")
    open_folder(page, "Docs")
    page.keyboard.press("Control+v")
    wait_message(page, "Moved 2 files")
    req = mock_calls(page, "fm_apply")[-1]["args"]["request"]
    check(req == {"op": "move", "items": [{"type": "entry", "id": b}, {"type": "entry", "id": a}], "dest": "Docs"}
          or req == {"op": "move", "items": [{"type": "entry", "id": a}, {"type": "entry", "id": b}], "dest": "Docs"},
          f"ids + the destination only: {req}")
    check(sorted(page.locator(".card.file .card-label").all_inner_texts()) == ["cover.png", "notes.txt", "report.pdf"],
          "pasted into Docs")
    check(selected_count(page) == 2, "the pasted items are selected")
    check(not visible(page, "#fm-paste"), "a cut is used up by Paste")
    page.keyboard.press("Control+z")
    wait_message(page, "Put back 2 files")
    check("notes.txt" in names_in_mock(page) and "cover.png" in names_in_mock(page), "Ctrl+Z undid the move")
    page.keyboard.press("Backspace")

    # Drag and drop onto a folder: our own data type, a token, no names.
    page.evaluate("""document.addEventListener('dragstart', e => { window.__dt = {
        types: [...e.dataTransfer.types],
        data: e.dataTransfer.getData('application/x-pyxis-items') }; })""")
    card(page, "clip.mp4").drag_to(card(page, "Family"))
    wait_until(page, "window.__mock.entries.some(e => e.name === 'Family/clip.mp4')", message="dropped into Family")
    dt = page.evaluate("window.__dt")
    check(dt["types"] == ["application/x-pyxis-items"] and re.fullmatch(r"[0-9a-f]{32}", dt["data"]),
          f"only a random token travels: {dt}")
    check(not mock_calls(page, "import_dropped") and not visible(page, "#drop-overlay"), "never an OS import")
    # Onto a breadcrumb: back to the top.
    open_folder(page, "Family")
    card(page, "clip.mp4").drag_to(page.locator("#breadcrumbs .crumb").first)
    wait_until(page, "window.__mock.entries.some(e => e.name === 'clip.mp4')", message="dropped on the Vault crumb")
    # A forged drop (not started here) is ignored.
    n = len(mock_calls(page, "fm_check"))
    page.evaluate("""(() => {
        const dt = new DataTransfer();
        dt.setData('application/x-pyxis-items', 'forged');
        const target = [...document.querySelectorAll('.card.folder')][0];
        target.dispatchEvent(new DragEvent('dragover', { dataTransfer: dt, bubbles: true, cancelable: true }));
        target.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    })()""")
    time.sleep(0.2)
    check(len(mock_calls(page, "fm_check")) == n, "a drop that didn't start here does nothing")
    # A folder can't be dropped into itself (nothing is sent).
    page.click("#breadcrumbs .crumb >> text=Vault")
    card(page, "Vacation").drag_to(card(page, "Vacation"))
    time.sleep(0.2)
    check(len(mock_calls(page, "fm_check")) == n, "no drop onto itself")


@scenario
def fm_conflicts_keep_both_replace_skip(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation")
    card(page, "notes.txt").click()
    page.click("#fm-copyto")
    page.wait_for_selector("#picker-dialog[open]")
    check(page.locator("#picker-tree [role=treeitem]").count() >= 10, "the folder tree")
    check(page.locator("#picker-reencrypt").count() == 0, "no re-encrypt-on-move option")
    page.locator("#picker-tree [role=treeitem]").first.click()
    page.screenshot(path=str(SHOTS / "fm-picker.png"))
    page.click("#picker-ok")
    page.wait_for_selector("#conflict-dialog[open]")
    check("“notes.txt” already exists in the top level." in text(page, "#conflict-text"), text(page, "#conflict-text"))
    check(not visible(page, "#conflict-all-row"), "no 'for all' with a single conflict")
    page.screenshot(path=str(SHOTS / "fm-conflict.png"))
    page.click("#conflict-keep")
    wait_message(page, "Copied 1 file")
    check("notes (2).txt" in names_in_mock(page), f"kept both: {names_in_mock(page)}")
    # Copy again, Replace this time.
    page.keyboard.press("Control+c")
    page.click("#breadcrumbs .crumb >> text=Vault")
    page.keyboard.press("Control+v")
    page.wait_for_selector("#conflict-dialog[open]")
    page.click("#conflict-replace")
    wait_message(page, "Replaced 1 existing file")
    tops = [e for e in page.evaluate("window.__mock.entries") if e["name"] == "notes.txt"]
    check(len(tops) == 1 and tops[0]["size"] == 300, f"replaced by the copy: {tops}")
    # Two clashes, "do this for all" + Skip: nothing changes.
    open_folder(page, "Vacation", "2024")
    card(page, "img1.jpg").locator(".card-main").click(modifiers=["Control"])
    card(page, "img2.jpg").locator(".card-main").click(modifiers=["Control"])
    page.keyboard.press("Control+c")
    before = len(names_in_mock(page))
    page.keyboard.press("Control+v")
    page.wait_for_selector("#conflict-dialog[open]")
    check("other 1 conflict" in text(page, "#conflict-all-label"), text(page, "#conflict-all-label"))
    page.check("#conflict-all")
    page.click("#conflict-skip")
    wait_message(page, "Skipped 2 items")
    check(len(names_in_mock(page)) == before, "skip for all: nothing added")
    # Cancel everything: not even fm_apply is called.
    calls = len(mock_calls(page, "fm_apply"))
    page.keyboard.press("Control+v")
    page.wait_for_selector("#conflict-dialog[open]")
    page.keyboard.press("Escape")
    wait_message(page, "Nothing was changed")
    check(len(mock_calls(page, "fm_apply")) == calls, "cancel sends nothing")
    # Duplicate keeps both without asking.
    page.keyboard.press("Escape")  # img1 + img2 are still selected
    card(page, "img1.jpg").click(button="right")
    page.locator("#context-menu .menu-item", has_text="Duplicate").click()
    wait_message(page, "Copied 1 file")
    check("Vacation/2024/img1 (2).jpg" in names_in_mock(page), "duplicate numbered")


@scenario
def fm_move_undo_and_copy(page):
    unlock(page)
    open_settings(page)
    check("F2" in page.text_content("#shortcut-list"), "the shortcuts are listed")
    page.keyboard.press("Escape")
    page.click("#view-grid")
    old = id_of(page, "notes.txt")
    card(page, "notes.txt").click()
    page.click("#fm-move")
    page.wait_for_selector("#picker-dialog[open]")
    check(page.locator("#picker-reencrypt").count() == 0, "no re-encrypt-on-move option")
    page.locator("#picker-tree [role=treeitem]", has_text="Docs").click()
    page.click("#picker-ok")
    # Said once: in the Undo toast (with its button), not also in the status line.
    wait_until(page, "document.getElementById('undo-text').textContent === 'Moved 1 file.'",
               message="instant move")
    check(text(page, "#vault-message") == "", "not repeated in the status line")
    check(id_of(page, "Docs/notes.txt") == old, "same id after a move")
    check(visible(page, "#undo-toast"), "undo offered for a move")
    page.click("#undo-btn")
    wait_until(page, "[...document.querySelectorAll('.card-label')].some(e => e.textContent === 'notes.txt')",
               message="undo brought the file back")
    check(id_of(page, "notes.txt") == old, "same id after undo")
    # A copy writes a new id; the message says each copy is re-encrypted.
    card(page, "notes.txt").click(button="right")
    page.locator("#context-menu .menu-item", has_text="Duplicate").click()
    wait_message(page, "Copied 1 file (each copy is re-encrypted)")


@scenario
def fm_delete_multiple_with_confirmation(page):
    unlock(page)
    page.click("#view-grid")
    card(page, "Docs").locator(".card-main").click(modifiers=["Control"])
    card(page, "notes.txt").locator(".card-main").click(modifiers=["Control"])
    page.keyboard.press("Delete")
    page.wait_for_selector("#delete-dialog[open]")
    check(text(page, "#delete-text") == "Delete 2 items (1 file and 1 folder with 1 file in it)?",
          text(page, "#delete-text"))
    check(page.evaluate("document.activeElement.id") == "delete-cancel", "Cancel has the focus")
    page.keyboard.press("Escape")
    check("Docs/report.pdf" in names_in_mock(page) and "notes.txt" in names_in_mock(page), "Esc deletes nothing")
    page.click("#fm-delete")
    page.wait_for_selector("#delete-dialog[open]")
    page.click("#delete-ok")
    wait_message(page, "Deleted 2 files")
    nid = None
    args = mock_calls(page, "fm_delete")[-1]["args"]
    check(args["items"][0] == {"type": "folder", "path": "Docs"} and args["items"][1]["type"] == "entry",
          f"folder by name, file by id: {args}")
    check(card(page, "Docs").count() == 0 and card(page, "notes.txt").count() == 0, "both gone")
    del nid


@scenario
def fm_export_file_folder_and_selection(page):
    unlock(page)
    page.click("#view-grid")
    # One file: the usual "Save as" (export_entry), from the context menu.
    cover = id_of(page, "cover.png")
    card(page, "cover.png").click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    page.locator("#context-menu .menu-item", has_text="Export…").click()
    wait_message(page, f"Saved to /home/user/Desktop/{cover}.out")
    check(len(mock_calls(page, "fm_export")) == 0, "a single file keeps its save dialog")

    # A folder: into a picked folder, keeping its structure (fm_export).
    card(page, "Vacation").click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    page.locator("#context-menu .menu-item", has_text="Export…").click()
    wait_message(page, "Exported 21 files and 5 folders to /home/user/Exports.")
    args = mock_calls(page, "fm_export")[-1]["args"]
    check(args == {"items": [{"type": "folder", "path": "Vacation"}]}, f"only a vault name is sent: {args}")
    written = page.evaluate("window.__mock.exported.written")
    check("Vacation/2024/Day trip/a.png" in written and "Vacation/beach.jpg" in written, f"structure kept: {written}")

    # Several items: the selection bar's Export… (and Ctrl+E) do the same.
    page.keyboard.press("Escape")
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    card(page, "notes.txt").locator(".card-main").click(modifiers=["Control"])
    check(visible(page, "#fm-export"), "Export… on the selection bar")
    page.click("#fm-export")
    wait_message(page, "Exported 2 files to /home/user/Exports.")
    ids = [i["id"] for i in mock_calls(page, "fm_export")[-1]["args"]["items"]]
    check(ids == [cover, id_of(page, "notes.txt")], f"entries by id: {ids}")
    page.evaluate("window.__mock.exportDest = null")  # the user closes the folder dialog
    before = page.evaluate("window.__mock.exported.written.length")
    page.keyboard.press("Control+e")
    wait_until(page, "window.__mock.calls.filter(c => c.cmd === 'fm_export').length === 3",
               message="Ctrl+E exports")
    check(page.evaluate("window.__mock.exported.written.length") == before, "closing the dialog exports nothing")

    # Progress, Lock greyed out, Cancel.
    page.evaluate("window.__mock.exportDest = '/home/user/Exports'; window.__mock.copyStepMs = 250")
    page.keyboard.press("Escape")
    card(page, "Vacation").locator(".card-main").click(modifiers=["Control"])
    page.keyboard.press("Control+e")
    wait_until(page, "document.getElementById('progress-label').textContent.includes('Exporting')",
               message="export progress")
    check(page.locator("#btn-lock").is_disabled(), "Lock is greyed out during an export")
    page.click("#btn-cancel")
    wait_message(page, "Export cancelled after")
    check("the file in progress was removed" in text(page, "#vault-message"), text(page, "#vault-message"))
    check(not page.locator("#btn-lock").is_disabled(), "Lock works again")


@scenario
def fm_search_scope_warnings_and_lock(page):
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation")
    page.select_option("#search-scope", "folder")
    check(page.get_attribute("#search", "placeholder") == "Search this folder…", "placeholder follows the scope")
    page.fill("#search", "notes")
    labels = page.locator(".card.file .card-label").all_inner_texts()
    check(labels == ["Vacation/notes.txt"], f"only this folder: {labels}")
    check("in “Vacation”" in text(page, "#breadcrumbs"), text(page, "#breadcrumbs"))
    page.select_option("#search-scope", "all")
    check(len(page.locator(".card.file .card-label").all_inner_texts()) == 2, "whole vault")
    page.press("#search", "Escape")
    # Lock forgets the clipboard, the selection and Undo.
    card(page, "notes.txt").click()
    page.keyboard.press("Control+x")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(not visible(page, "#fm-bar") and not visible(page, "#undo-toast"), "nothing left after Lock")
    unlock(page)
    check(page.locator(".cut").count() == 0 and not visible(page, "#fm-paste"), "clipboard empty after unlock")


# ---- Folder tree side panel (treepanel.js, foldertree.js) ------------------------------


def tree_row(page, name):
    """The tree row whose label is exactly `name`."""
    return page.locator("#tree-rows .tree-row").filter(
        has=page.locator(".tree-label", has_text=re.compile(f"^{re.escape(name)}$")))


def tree_labels(page):
    return page.locator("#tree-rows .tree-label").all_inner_texts()


def tree_focus(page):
    """The label of the row aria-activedescendant points at (the tree's focus)."""
    return page.evaluate("""(() => {
        const id = document.getElementById('folder-tree').getAttribute('aria-activedescendant');
        const row = id && document.getElementById(id);
        return row ? row.querySelector('.tree-label').textContent : null; })()""")


def crumbs(page):
    return page.locator("#breadcrumbs .crumb").all_inner_texts()


def drag_start(page, source):
    """Presses on `source` and starts an item drag. The target is measured
    only after that: starting a drag selects the item, which shows the
    selection bar and moves everything below it down a little."""
    source.hover()
    page.mouse.down()
    box = source.bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2 + 8, box["y"] + box["height"] / 2 + 8)


def drag_over(page, target, dx=0):
    """Moves an item drag onto `target` in a few separate moves (each one
    is a dragover for the page)."""
    for k in range(4):
        box = target.bounding_box()
        page.mouse.move(box["x"] + box["width"] / 2 + dx + k, box["y"] + box["height"] / 2)


def drag_onto(page, source, target):
    drag_start(page, source)
    drag_over(page, target)
    page.mouse.up()


@scenario
def tree_navigation_sync_and_keyboard(page):
    unlock(page)
    page.click("#view-grid")
    check(visible(page, "#tree-panel"), "the folder tree is shown by default on a wide window")
    check(page.get_attribute("#folder-tree", "role") == "tree", "ARIA tree")
    check(tree_labels(page) == ["Vault", "Broken", "Docs", "Family", "Vacation", "Weird"],
          f"top level, natural order, closed: {tree_labels(page)}")
    check(tree_row(page, "Vault").get_attribute("aria-selected") == "true", "the top level is the current folder")
    check(tree_row(page, "Vacation").get_attribute("aria-expanded") == "false", "folders start closed")
    check(tree_row(page, "Docs").get_attribute("aria-expanded") is None, "no children: no expand state")
    check(tree_row(page, "Vacation").get_attribute("aria-level") == "2", "levels for screen readers")

    # Click = navigate; the breadcrumbs follow.
    tree_row(page, "Vacation").click()
    check(crumbs(page) == ["Vault", "Vacation"], f"tree click opens the folder: {crumbs(page)}")
    check(tree_row(page, "Vacation").get_attribute("aria-selected") == "true", "and highlights it")
    # Navigating in the file list opens the tree down to the folder.
    open_folder(page, "2024")
    open_folder(page, "Day trip")
    check(tree_row(page, "Day trip").get_attribute("aria-selected") == "true", "deep folder highlighted")
    check(tree_row(page, "2024").get_attribute("aria-expanded") == "true", "parents opened")
    check(tree_row(page, "Vacation").get_attribute("aria-selected") == "false", "only one current folder")
    # And the breadcrumbs move the tree back.
    page.locator("#breadcrumbs .crumb", has_text="Vacation").click()
    check(tree_row(page, "Vacation").get_attribute("aria-selected") == "true", "breadcrumb click syncs the tree")
    page.keyboard.press("Backspace")
    check(tree_row(page, "Vault").get_attribute("aria-selected") == "true", "Backspace syncs the tree")

    # The arrow on a row opens/closes without navigating.
    tree_row(page, "Family").locator(".twisty").click()
    check(tree_row(page, "Family").get_attribute("aria-expanded") == "true", "twisty opens")
    check("Clips" in tree_labels(page) and "Old" in tree_labels(page), f"children shown: {tree_labels(page)}")
    check(crumbs(page) == ["Vault"], "the twisty doesn't navigate")
    tree_row(page, "Family").locator(".twisty").click()
    check("Clips" not in tree_labels(page), "twisty closes")

    # Keyboard: the WAI-ARIA tree pattern.
    page.focus("#folder-tree")
    check(tree_focus(page) == "Family", f"focus stays on the row last clicked: {tree_focus(page)}")
    page.keyboard.press("Home")
    check(tree_focus(page) == "Vault", f"Home: {tree_focus(page)}")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowDown")
    check(tree_focus(page) == "Family", f"↓ moves: {tree_focus(page)}")
    page.keyboard.press("ArrowRight")
    check(tree_row(page, "Family").get_attribute("aria-expanded") == "true", "→ opens")
    page.keyboard.press("ArrowRight")
    check(tree_focus(page) == "Clips", f"→ on an open folder goes in: {tree_focus(page)}")
    page.keyboard.press("ArrowLeft")
    check(tree_focus(page) == "Family", "← goes up")
    page.keyboard.press("ArrowLeft")
    check(tree_row(page, "Family").get_attribute("aria-expanded") == "false", "← closes")
    page.keyboard.press("End")
    check(tree_focus(page) == "Weird", "End")
    page.keyboard.press("Home")
    check(tree_focus(page) == "Vault", "Home")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    check(crumbs(page) == ["Vault", "Docs"], f"Enter opens the focused folder: {crumbs(page)}")
    check(page.evaluate("document.activeElement.id") == "folder-tree", "focus stays in the tree")
    # File-manager keys in the tree act on the focused FOLDER, not the files.
    page.keyboard.press("F2")
    page.wait_for_selector("#name-dialog[open]")
    check(page.input_value("#name-input") == "Docs", "F2 renames the focused folder")
    page.keyboard.press("Escape")
    page.focus("#folder-tree")
    page.keyboard.press("Delete")
    page.wait_for_selector("#delete-dialog[open]")
    check("Docs" in text(page, "#delete-text"), f"Delete asks about the folder: {text(page, '#delete-text')}")
    page.keyboard.press("Escape")
    check(not mock_calls(page, "fm_delete"), "nothing deleted on Esc")

    # Names are text, never HTML (also in the tree).
    page.locator("#breadcrumbs .crumb", has_text="Vault").click()
    page.click("#btn-new-folder")
    page.wait_for_selector("#name-dialog[open]")
    page.fill("#name-input", "<img src=x onerror=alert(1)>")
    page.keyboard.press("Enter")
    wait_message(page, "Created the folder")
    check("<img src=x onerror=alert(1)>" in tree_labels(page), "a hostile folder name shows as text")
    check(page.locator("#folder-tree img").count() == 0, "no element was made from a name")

    # Open/closed state is remembered while unlocked, forgotten on Lock.
    if tree_row(page, "Vacation").get_attribute("aria-expanded") == "false":  # opened above already
        tree_row(page, "Vacation").locator(".twisty").click()
    check(tree_row(page, "Vacation").get_attribute("aria-expanded") == "true", "Vacation open")
    open_folder(page, "Docs")
    check(tree_row(page, "Vacation").get_attribute("aria-expanded") == "true", "state kept while navigating")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(page.locator("#tree-rows .tree-row").count() == 0, "Lock empties the tree")
    unlock(page)
    check(tree_row(page, "Vacation").get_attribute("aria-expanded") == "false", "Lock forgot the open folders")
    # localStorage holds only the panel's two numbers, never a folder name.
    stored = page.evaluate("JSON.stringify(Object.fromEntries(Object.entries(localStorage)))")
    for name in ("Vacation", "Docs", "Family", "Day trip", "onerror"):
        check(name not in stored, f"{name!r} must not be in localStorage: {stored}")
    page.screenshot(path=str(SHOTS / "tree-panel.png"))


@scenario
def tree_toggle_resize_and_persist(page):
    unlock(page)
    width = page.evaluate("document.getElementById('tree-panel').getBoundingClientRect().width")
    # Drag the handle 100 px to the right.
    handle = page.locator("#tree-resizer").bounding_box()
    page.mouse.move(handle["x"] + 3, handle["y"] + 100)
    page.mouse.down()
    page.mouse.move(handle["x"] + 53, handle["y"] + 100, steps=3)
    page.mouse.move(handle["x"] + 103, handle["y"] + 100, steps=3)
    page.mouse.up()
    wider = page.evaluate("document.getElementById('tree-panel').getBoundingClientRect().width")
    check(abs(wider - width - 100) <= 2, f"resized by dragging: {width} -> {wider}")
    page.focus("#tree-resizer")
    page.keyboard.press("ArrowLeft")
    after_key = page.evaluate("document.getElementById('tree-panel').getBoundingClientRect().width")
    check(abs(after_key - (wider - 16)) <= 2, f"← narrows by 16 px: {after_key}")
    check(page.get_attribute("#tree-resizer", "aria-valuenow") == str(round(after_key)), "aria-valuenow follows")
    stored = page.evaluate("JSON.parse(localStorage.getItem('pyxis.tree.v1'))")
    check(set(stored) == {"visible", "width"} and stored["visible"] is True, f"two values only: {stored}")
    # Hide it; the button says so; it stays hidden after a restart.
    page.click("#btn-tree")
    check(not visible(page, "#tree-panel") and page.get_attribute("#btn-tree", "aria-pressed") == "false", "hidden")
    page.reload()
    unlock(page)
    check(not visible(page, "#tree-panel"), "hidden after a restart")
    page.click("#btn-tree")
    check(visible(page, "#tree-panel") and page.get_attribute("#btn-tree", "aria-pressed") == "true", "shown again")
    restored = page.evaluate("document.getElementById('tree-panel').getBoundingClientRect().width")
    check(abs(restored - after_key) <= 2, f"width remembered: {restored} vs {after_key}")
    check(tree_row(page, "Vault").count() == 1, "rows drawn once shown")


@scenario
def tree_drag_move_context_menu_and_undo(page):
    unlock(page)
    page.click("#view-grid")
    # Drag a file from the grid onto a folder in the tree: same move + undo path.
    drag_onto(page, card(page, "clip.mp4"), tree_row(page, "Family"))
    wait_until(page, "window.__mock.entries.some(e => e.name === 'Family/clip.mp4')", message="dropped on the tree")
    req = mock_calls(page, "fm_apply")[-1]["args"]["request"]
    check(req == {"op": "move", "items": [{"type": "entry", "id": id_of(page, "Family/clip.mp4")}], "dest": "Family"},
          f"ids + the destination only: {req}")
    check(visible(page, "#undo-toast"), "undo offered")
    check(not mock_calls(page, "import_dropped"), "never an OS import")
    page.keyboard.press("Control+z")
    wait_message(page, "Put back 1 file")
    check("clip.mp4" in names_in_mock(page), "Ctrl+Z undid the tree drop")
    # A selection of two, dropped deep: the drag opens a closed folder on hover.
    card(page, "notes.txt").click()
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    drag_start(page, card(page, "notes.txt"))
    drag_over(page, tree_row(page, "Vacation"))
    page.clock.run_for(1000)  # hover long enough to spring Vacation open
    drag_over(page, tree_row(page, "Vacation"), dx=5)
    check(tree_row(page, "Vacation").get_attribute("aria-expanded") == "true", "hovering a drag opens the folder")
    drag_over(page, tree_row(page, "2023"))
    page.mouse.up()
    wait_until(page, "['Vacation/2023/notes.txt', 'Vacation/2023/cover.png'].every("
               "n => window.__mock.entries.some(e => e.name === n))", message="both dropped into Vacation/2023")
    # A folder can't be dropped into itself through the tree either.
    n = len(mock_calls(page, "fm_check"))
    drag_onto(page, card(page, "Vacation"), tree_row(page, "2023"))
    time.sleep(0.2)
    check(len(mock_calls(page, "fm_check")) == n, "no drop into itself")

    # Right-click a folder in the tree: its own menu, acting on that folder.
    page.keyboard.press("Escape")
    tree_row(page, "Docs").click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    items = page.locator("#context-menu .menu-item").all_inner_texts()
    for want in ("Open", "New folder inside…", "Rename…", "Export…", "Delete…"):
        check(any(i.startswith(want) for i in items), f"tree menu has {want}: {items}")
    check(not any(i.startswith("Duplicate") for i in items), "only what makes sense for one folder")
    page.keyboard.press("Escape")
    check(page.evaluate("document.activeElement.id") == "folder-tree", "Esc puts the focus back in the tree")
    tree_row(page, "Docs").click(button="right")
    page.locator("#context-menu .menu-item", has_text="Rename…").click()
    page.wait_for_selector("#name-dialog[open]")
    page.fill("#name-input", "Papers")
    page.keyboard.press("Enter")
    wait_message(page, "Renamed “Docs” to “Papers”")
    check("Papers/report.pdf" in names_in_mock(page), "renamed from the tree menu")
    check("Papers" in tree_labels(page) and "Docs" not in tree_labels(page), f"tree updated: {tree_labels(page)}")
    page.keyboard.press("Control+z")
    wait_message(page, "Put back")
    check("Docs" in tree_labels(page), "undo updates the tree")
    # New folder inside a tree folder: created there and shown in the tree.
    tree_row(page, "Family").click(button="right")
    page.locator("#context-menu .menu-item", has_text="New folder inside…").click()
    page.wait_for_selector("#name-dialog[open]")
    page.fill("#name-input", "Fresh")
    page.keyboard.press("Enter")
    wait_message(page, "Created the folder")
    check(mock_calls(page, "fm_mkdir")[-1]["args"] == {"path": "Family/Fresh"}, "made inside Family")
    check(tree_row(page, "Fresh").count() == 1, "the tree opened down to it")
    # Delete from the tree menu (asks first).
    tree_row(page, "Fresh").click(button="right")
    page.locator("#context-menu .menu-item", has_text="Delete…").click()
    page.wait_for_selector("#delete-dialog[open]")
    check("empty folder “Fresh”" in text(page, "#delete-text"), text(page, "#delete-text"))
    page.click("#delete-dialog button[value='delete']")
    wait_message(page, "Deleted")
    check(tree_row(page, "Fresh").count() == 0, "gone from the tree")
    # The top level's menu has no Rename/Delete.
    tree_row(page, "Vault").click(button="right")
    items = page.locator("#context-menu .menu-item").all_inner_texts()
    check(not any(i.startswith(("Rename", "Delete")) for i in items), f"top level: {items}")
    page.keyboard.press("Escape")


@scenario
def tree_thousands_of_folders_virtualised(page):
    # 3,000 folders under "Many", plus one 120 levels deep, before unlocking.
    page.evaluate("""(() => {
        const add = (i, name) => window.__mock.entries.push(
            { id: (0x100000 + i).toString(16).padStart(32, '0'), name, size: 10, kind: 'other' });
        for (let i = 0; i < 3000; i++) add(i, `Many/f${i}/x.txt`);
        add(5000, Array.from({ length: 120 }, (_, i) => `d${i}`).join('/') + '/leaf.txt');
    })()""")
    unlock(page)
    tree_row(page, "Many").locator(".twisty").click()
    rows_in_dom = page.locator("#tree-rows .tree-row").count()
    check(rows_in_dom < 120, f"only the visible rows are DOM nodes: {rows_in_dom}")
    spacer = page.evaluate("document.getElementById('tree-spacer').getBoundingClientRect().height")
    total = page.evaluate("Number(getComputedStyle(document.getElementById('tree-spacer')).getPropertyValue('--rows'))")
    check(total > 3000 and abs(spacer - total * 26) < 2, f"the scroll area fits every row: {total} rows, {spacer}px")
    page.focus("#folder-tree")
    page.keyboard.press("End")
    check(tree_focus(page) == "Weird", f"End reaches the last row: {tree_focus(page)}")
    check(page.evaluate("document.getElementById('folder-tree').scrollTop") > 3000 * 20, "scrolled to it")
    # f2999 sits just above the next top-level folders; walk up to it.
    for _ in range(5):
        if tree_focus(page) == "f2999":
            break
        page.keyboard.press("ArrowUp")
    check(tree_focus(page) == "f2999", f"natural order puts f2999 last: {tree_focus(page)}")
    page.keyboard.press("Enter")
    check(crumbs(page) == ["Vault", "Many", "f2999"], f"opened: {crumbs(page)}")
    # Deep nesting: → walks in, 120 levels.
    page.keyboard.press("Home")
    for _ in range(5):  # "d0" sorts right after "Broken" (digits before letters)
        if tree_focus(page) == "d0":
            break
        page.keyboard.press("ArrowDown")
    check(tree_focus(page) == "d0", tree_focus(page))
    for _ in range(240):
        page.keyboard.press("ArrowRight")
    check(tree_focus(page) == "d119", f"deepest folder reached: {tree_focus(page)}")
    page.keyboard.press("Enter")
    check(len(crumbs(page)) == 121, f"breadcrumbs for 120 levels: {len(crumbs(page))}")
    level = page.evaluate("document.getElementById(document.getElementById('folder-tree')"
                          ".getAttribute('aria-activedescendant')).getAttribute('aria-level')")
    check(level == "121", f"aria-level {level}")


# ---- Rubber-band selection (rubberband.js, marquee.js) ---------------------------------


def grid_gap_point(page):
    """A point in the gap just left of the second card in the first row (empty space)."""
    return page.evaluate("""(() => {
        const cards = [...document.querySelectorAll('#grid .card')];
        const a = cards[0].getBoundingClientRect(), b = cards[1].getBoundingClientRect();
        return { x: (a.right + b.left) / 2, y: a.top + 5 }; })()""")


def selected_keys(page):
    return page.evaluate("[...document.querySelectorAll('[data-key][aria-selected=\"true\"]')].map(n => n.dataset.key).sort()")


def touched_keys(page, x1, y1, x2, y2):
    """What a band from (x1,y1) to (x2,y2) touches, worked out from the layout."""
    return page.evaluate(f"""(() => {{
        const l = Math.min({x1}, {x2}), r = Math.max({x1}, {x2}), t = Math.min({y1}, {y2}), b = Math.max({y1}, {y2});
        return [...document.querySelectorAll('#grid [data-key], #file-rows [data-key]')].filter(n => {{
            const q = n.getBoundingClientRect();
            return q.left <= r && q.right >= l && q.top <= b && q.bottom >= t; }}).map(n => n.dataset.key).sort(); }})()""")


def drawn_band_keys(page):
    """What the DRAWN rectangle (#band) touches, from the layout right now."""
    r = page.evaluate("(() => { const r = document.getElementById('band').getBoundingClientRect();"
                      " return [r.left, r.top, r.right, r.bottom]; })()")
    return touched_keys(page, *r)


def band(page, start, end, modifiers=(), steps=6, release=True):
    """Drags a rubber band from `start` to `end` (window coordinates).
    Returns what the drawn rectangle touched just before letting go. (The
    list may move down while dragging, when the selection bar appears; the
    band stays glued to the items, so the drawn rectangle is the truth.)"""
    for m in modifiers:
        page.keyboard.down(m)
    page.mouse.move(start["x"], start["y"])
    page.mouse.down()
    page.mouse.move(end["x"], end["y"], steps=steps)
    touched = drawn_band_keys(page)
    if release:
        page.mouse.up()
    for m in modifiers:
        page.keyboard.up(m)
    return touched


@scenario
def rubber_band_grid_list_modifiers_and_scroll(page):
    unlock(page)
    page.click("#view-grid")
    start = grid_gap_point(page)
    second = page.locator("#grid .card").nth(1).bounding_box()
    # A band from the gap across the second and third cards of row 1 and row 2.
    end = {"x": second["x"] + second["width"] * 1.5, "y": second["y"] + second["height"] * 1.9}
    want = band(page, start, end, release=False)
    check(visible(page, "#band"), "the rectangle is drawn")
    check(len(want) >= 3 and selected_keys(page) == want, f"live selection {selected_keys(page)} vs {want}")
    page.mouse.up()
    check(not visible(page, "#band"), "the rectangle goes away")
    check(selected_keys(page) == want, "the click that ends a band doesn't clear it")
    check(f"{len(want)} selected" in text(page, "#fm-count"), "the selection bar counts it")
    # Esc during a drag gives the old selection back. (The selection bar
    # is shown now and moved the list down: measure the gap again.)
    start = grid_gap_point(page)
    band(page, start, {"x": start["x"] + 5, "y": start["y"] + 400}, release=False)
    page.keyboard.press("Escape")
    page.mouse.up()
    check(selected_keys(page) == want and not visible(page, "#band"), "Esc restores the selection")
    # Ctrl adds; Shift flips.
    first = page.locator("#grid .card").nth(0).bounding_box()
    only_first = {"x": first["x"] + 20, "y": first["y"] + 20}
    before = set(want)
    band(page, start, only_first, modifiers=["Control"])
    added = set(selected_keys(page))
    first_key = page.locator("#grid .card").nth(0).get_attribute("data-key")
    check(added == before | {first_key}, f"Ctrl adds: {added}")
    touched = band(page, start, end, modifiers=["Shift"])
    flipped = set(selected_keys(page))
    check(flipped == added ^ set(touched), f"Shift flips what the band touches: {flipped}")
    # A short press on empty space is still a click: it clears.
    page.mouse.click(start["x"], start["y"])
    check(selected_keys(page) == [], "plain click on empty space clears")

    # Bigger cards (a different thumbnail size): hit-testing uses the real layout.
    page.evaluate("document.getElementById('grid').style.setProperty('grid-template-columns',"
                  " 'repeat(auto-fill, minmax(320px, 1fr))')")
    start = grid_gap_point(page)
    end = {"x": start["x"] + 60, "y": start["y"] + 420}  # into the second row of big cards
    want = band(page, start, end)
    check(selected_keys(page) == want and len(want) >= 2, f"big cards: {selected_keys(page)} vs {want}")
    page.evaluate("document.getElementById('grid').style.removeProperty('grid-template-columns')")
    page.keyboard.press("Escape")

    # Auto-scroll: a small window, drag to the bottom edge and hold.
    page.set_viewport_size({"width": 1000, "height": 420})
    open_folder(page, "Vacation", "2024", "Burst")
    page.evaluate("document.getElementById('file-area').scrollTop = 0")
    start = grid_gap_point(page)
    band(page, start, {"x": start["x"] + 30, "y": 415}, release=False)
    y0 = page.evaluate("document.getElementById('file-area').scrollTop")
    page.clock.run_for(1500)
    page.mouse.move(start["x"] + 31, 416)
    y1 = page.evaluate("document.getElementById('file-area').scrollTop")
    check(y1 > y0 + 50, f"the list scrolls while the pointer is at the bottom: {y0} -> {y1}")
    check(page.evaluate("window.scrollY") == 0, "the page itself never scrolls")
    # The band never grows past the list's content (no endless scrolling).
    over = page.evaluate("""(() => { const a = document.getElementById('file-area'), b = document.getElementById('band');
        return b.offsetTop + b.offsetHeight - a.scrollHeight; })()""")
    check(over <= 1, f"band stays inside the list: {over}px past the end")
    touched = drawn_band_keys(page)
    page.mouse.up()
    last_row = page.evaluate("""(() => { const cards = [...document.querySelectorAll('#grid .card')];
        const top = Math.max(...cards.map(c => c.offsetTop));
        return cards.filter(c => c.offsetTop === top).map(c => c.dataset.key); })()""")
    sel = selected_keys(page)
    check(sel == touched and len(sel) >= 3 and set(sel) & set(last_row),
          f"the band grew with the scroll down to the last row: {sel} (last row {last_row})")
    check(page.evaluate("[...document.querySelectorAll('#grid .card')].every(c => "
                        "c.querySelector('.select-box').checked === (c.getAttribute('aria-selected') === 'true'))"),
          "tick boxes match")
    page.set_viewport_size({"width": 1280, "height": 800})
    page.keyboard.press("Escape")

    # List view: start below the rows and drag up over them.
    page.click("#breadcrumbs .crumb >> text=Vault")
    page.click("#view-list")
    rows = page.locator("#file-rows tr")
    last = rows.nth(rows.count() - 1).bounding_box()
    start = {"x": last["x"] + 200, "y": last["y"] + last["height"] + 30}
    third = rows.nth(rows.count() - 3).bounding_box()
    end = {"x": third["x"] + 300, "y": third["y"] + 5}
    want = band(page, start, end)
    check(len(want) >= 3 and selected_keys(page) == want, f"list view: {selected_keys(page)} vs {want}")
    page.screenshot(path=str(SHOTS / "rubber-band-list.png"))


def area_frame(page):
    """Lets the windowed grid redraw after a scroll (it waits for a frame;
    the scroll event itself comes with a real frame, so send it now)."""
    page.evaluate("document.getElementById('file-area').dispatchEvent(new Event('scroll'))")
    page.clock.run_for(50)


def area_keys(page):
    """Keys of the cards/rows now in the page (spacer rows have none)."""
    return page.evaluate("[...document.querySelectorAll('#grid [data-key], #file-rows [data-key]')]"
                         ".map(n => n.dataset.key)")


@scenario
def desktop_large_folder_virtual_grid_rubber_band_keyboard_and_list(page):
    """A desktop folder past VIRTUAL_THRESHOLD: only the cards near the
    viewport exist, all of one height (tags stay on one line), cards are kept
    across scroll steps, keyboard focus survives its card scrolling away, a
    rubber band far down hits the cards it covers, and the list's spacer
    rows are never counted as files."""
    # Tag every third picture (several long tags: they must not wrap).
    page.evaluate("""for (const e of window.__mock.entries) {
        const m = /^pic-(\\d+)\\.jpg$/.exec(e.name);
        if (m && Number(m[1]) % 3 === 0) e.tags = ['Holiday', 'Family reunion 2024', 'Beach', 'Sunset', 'Best'];
    }""")
    unlock(page)
    page.click("#view-grid")
    wait_until(page, "document.getElementById('grid').classList.contains('virtual')", message="virtual grid")
    total = page.evaluate("window.__mock.entries.filter(e => !e.name.includes('/')).length")
    mounted = page.locator("#grid .card").count()
    check(0 < mounted < 200 and mounted < total, f"only the cards near the viewport exist: {mounted} of {total}+")
    heights = page.evaluate("[...new Set([...document.querySelectorAll('#grid .card')]"
                            ".map(c => Math.round(c.getBoundingClientRect().height)))]")
    check(len(heights) == 1, f"every card has one height: {heights}")
    chips = page.evaluate("Math.max(...[...document.querySelectorAll('#grid .tag-chips')]"
                          ".map(c => c.getBoundingClientRect().height))")
    check(chips < 30, f"tags stay on one line: {chips}px")

    # Scrolling a little keeps the cards that stay in the window (same nodes).
    page.evaluate("window.__kept = document.querySelectorAll('#grid .card')[12]")
    kept_key = page.evaluate("window.__kept.dataset.key")
    page.evaluate("document.getElementById('file-area').scrollTop += 150")
    area_frame(page)
    check(page.evaluate("window.__kept.isConnected"), "a card still in the window is not rebuilt")
    check(page.evaluate(f"document.querySelector('#grid [data-key=\"{kept_key}\"]') === window.__kept"),
          "and it is the same node")
    page.evaluate("document.getElementById('file-area').scrollTop = 0")
    area_frame(page)

    # Keyboard focus: select a picture, step right, scroll it far away.
    first_pic = page.locator("#grid .card.file").first
    first_pic.locator(".card-main").click(modifiers=["Control"])  # select, don't open
    page.keyboard.press("ArrowRight")
    focus_key = page.evaluate("document.activeElement.dataset.key")
    focus_left = page.evaluate("Math.round(document.activeElement.getBoundingClientRect().left)")
    check(bool(focus_key), "a card has the focus")
    page.evaluate("document.getElementById('file-area').scrollTop = 6000")
    area_frame(page)
    check(focus_key not in area_keys(page), f"the focused card left the page: {focus_key} "
          f"{page.evaluate('document.getElementById(\'file-area\').scrollTop')} {area_keys(page)[:3]}")
    check(page.evaluate("document.activeElement.id") == "file-area", "focus waits on the list, not <body>")
    page.evaluate("document.getElementById('file-area').scrollTop = 0")
    area_frame(page)
    check(page.evaluate("document.activeElement.dataset?.key") == focus_key, "it comes back to its card")
    page.evaluate("document.getElementById('file-area').scrollTop = 6000")
    area_frame(page)
    page.keyboard.press("ArrowDown")
    area_frame(page)
    now = page.evaluate("""(() => { const a = document.activeElement, r = a.getBoundingClientRect(),
        v = document.getElementById('file-area').getBoundingClientRect();
        return { key: a.dataset.key, left: Math.round(r.left), inView: r.top >= v.top - 1 && r.bottom <= v.bottom + 1 }; })()""")
    check(now["key"] and now["key"] != focus_key and now["left"] == focus_left and now["inView"],
          f"a key while away moves on from the focused card (one row down, in view): {now}")
    page.keyboard.press("Escape")

    # A rubber band far down the folder hits exactly the cards it covers.
    page.evaluate("document.getElementById('file-area').scrollTop = 5000")
    area_frame(page)
    pts = page.evaluate("""(() => {
        const v = document.getElementById('file-area').getBoundingClientRect();
        const cards = [...document.querySelectorAll('#grid .card')].filter(c => {
            const r = c.getBoundingClientRect(); return r.top >= v.top + 5; });
        const a = cards[0].getBoundingClientRect(), b = cards[1].getBoundingClientRect();
        return { start: { x: (a.right + b.left) / 2, y: a.top + 5 },
                 end: { x: b.left + b.width * 1.5, y: Math.min(b.top + b.height * 1.3, v.bottom - 5) } }; })()""")
    want = band(page, pts["start"], pts["end"])
    check(len(want) >= 4 and selected_keys(page) == want, f"band far down: {selected_keys(page)} vs {want}")
    page.keyboard.press("Escape")

    # List view: one row height, spacer rows aren't files.
    page.click("#view-list")
    wait_until(page, "document.getElementById('file-rows').classList.contains('virtual')", message="virtual list")
    page.evaluate("document.getElementById('file-area').scrollTop = 4000")
    area_frame(page)
    rows = page.evaluate("""(() => {
        const rs = [...document.querySelectorAll('#file-rows tr[data-key]')];
        const tops = rs.map(r => r.getBoundingClientRect().top);
        return { n: rs.length, all: document.querySelectorAll('#file-rows tr').length,
                 spacersKeyed: [...document.querySelectorAll('#file-rows tr.virtual-spacer')].some(r => r.dataset.key),
                 heights: [...new Set(rs.map(r => Math.round(r.getBoundingClientRect().height)))],
                 steady: tops.every((t, i) => i === 0 || Math.abs(t - tops[i - 1] - (tops[1] - tops[0])) < 1) }; })()""")
    check(rows["all"] == rows["n"] + 2 and not rows["spacersKeyed"], f"two spacer rows, not files: {rows}")
    check(len(rows["heights"]) == 1 and rows["steady"], f"rows of one height, evenly placed: {rows}")
    check(0 < rows["n"] < 200, f"only the rows near the viewport exist: {rows['n']}")


desktop_large_folder_virtual_grid_rubber_band_keyboard_and_list.bulk_images = 400


@scenario
def rubber_band_leaves_items_ticks_and_menu_alone(page):
    unlock(page)
    page.click("#view-grid")
    # Pressing on an item and dragging is a normal item drag, never a band.
    page.evaluate("window.__sawBand = false; new MutationObserver(() => { if (!document.getElementById('band')"
                  ".classList.contains('hidden')) window.__sawBand = true; }).observe(document.getElementById('band'),"
                  " { attributes: true })")
    card(page, "clip.mp4").drag_to(card(page, "Family"))
    wait_until(page, "window.__mock.entries.some(e => e.name === 'Family/clip.mp4')", message="item drag still moves")
    check(not page.evaluate("window.__sawBand"), "no band when pressing on an item")
    # Tick boxes after a band: still in step with the selection (tick-lag fix).
    start = grid_gap_point(page)
    second = page.locator("#grid .card").nth(1).bounding_box()
    band(page, start, {"x": second["x"] + 30, "y": second["y"] + 30})
    check(len(selected_keys(page)) == 1, f"band picked one: {selected_keys(page)}")
    card(page, "notes.txt").hover()
    card(page, "notes.txt").locator(".select-box").click()
    check(card(page, "notes.txt").locator(".select-box").is_checked(), "tick after a band shows at once")
    check(page.evaluate("[...document.querySelectorAll('#grid .card')].every(c => "
                        "c.querySelector('.select-box').checked === (c.getAttribute('aria-selected') === 'true'))"),
          "every box matches")
    check(len(selected_keys(page)) == 2, "the tick added to the band's selection")
    # Right-click on empty space: the folder menu, no band, selection kept.
    page.mouse.click(start["x"], start["y"], button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    items = page.locator("#context-menu .menu-item").all_inner_texts()
    check(items[0].startswith("New folder"), f"background menu: {items}")
    check(not visible(page, "#band") and len(selected_keys(page)) == 2, "right-click never bands")
    page.keyboard.press("Escape")
    # Keyboard selection is untouched.
    card(page, "notes.txt").click()
    page.keyboard.press("Shift+ArrowLeft")
    check(len(selected_keys(page)) == 2, "Shift+← still extends")
    # Lock in the middle of a band: nothing stays drawn.
    band(page, start, {"x": start["x"] + 200, "y": start["y"] + 200}, release=False)
    page.evaluate("document.getElementById('btn-lock').click()")
    page.wait_for_selector("#screen-start:not(.hidden)")
    page.mouse.up()
    check(not visible(page, "#band") and not page.evaluate("document.body.classList.contains('banding')"),
          "Lock ends the band")



# ---- Step 11c: tags, plain-language errors, Argon2 strength ----------------------------


def chips_of(page, name):
    """The tag chips on the grid card called `name`."""
    return card(page, name).locator(".tag-chip").all_inner_texts()


def open_tag_dialog(page):
    page.click("#fm-tags")
    page.wait_for_selector("#tag-dialog[open]")


@scenario
def c11_tags_add_filter_chips_and_follow(page):
    unlock(page)
    page.click("#view-grid")
    check(page.locator("#tag-filter").count() == 0, "no tag dropdown any more (one Tags control)")
    check(visible(page, "#btn-tag-cloud") and not visible(page, "#tag-count"), "Tags button, no badge")
    # Two files at the top level, tagged together.
    card(page, "notes.txt").click()
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    check(visible(page, "#fm-tags"), "Tags… is in the selection bar")
    open_tag_dialog(page)
    check("For 2 files" in text(page, "#tag-for"), text(page, "#tag-for"))
    check("No tags yet" in text(page, "#tag-current"), "empty list")
    # Refused on the page already (same words as Rust); nothing sent.
    page.fill("#tag-input", "bad\u202etag")
    page.evaluate("document.getElementById('tag-input').value = 'bad\u202etag'")
    page.click("#tag-add")
    check("direction" in text(page, "#tag-error"), text(page, "#tag-error"))
    page.evaluate("document.getElementById('tag-input').value = 'a\u200bb'")
    page.click("#tag-add")
    check("invisible" in text(page, "#tag-error"), text(page, "#tag-error"))
    page.fill("#tag-input", "x" * 49)
    page.click("#tag-add")
    check("48" in text(page, "#tag-error"), text(page, "#tag-error"))
    check(not mock_calls(page, "tags_add"), "nothing sent for refused tags")
    page.fill("#tag-input", "  Beach   Day ")
    page.keyboard.press("Enter")
    wait_until(page, "document.getElementById('tag-status').textContent.includes('Added')",
               message="tag added")
    check(text(page, "#tag-status") == "Added “Beach Day” to 2 files.", text(page, "#tag-status"))
    call = mock_calls(page, "tags_add")[-1]["args"]
    check(call["tag"] == "Beach Day" and all(set(i) == {"type", "id"} for i in call["items"]),
          f"normalized tag, ids only: {call}")
    # Same tag in other case: one tag (case-insensitive), nothing changes.
    page.fill("#tag-input", "BEACH DAY")
    page.keyboard.press("Enter")
    wait_until(page, "document.getElementById('tag-status').textContent.includes('already had')")
    page.fill("#tag-input", "Kids")
    page.keyboard.press("Enter")
    wait_until(page, "document.getElementById('tag-current').textContent.includes('Kids')")
    page.keyboard.press("Escape")
    wait_until(page, "!document.getElementById('tag-dialog').open")
    check(chips_of(page, "cover.png") == ["Beach Day", "Kids"], f"chips: {chips_of(page, 'cover.png')}")
    check(chips_of(page, "notes.txt") == ["Beach Day", "Kids"], "chips on the other file")
    check(all("Beach" not in n for n in names_in_mock(page)),
          "tags are never part of file names")

    # Tag a whole folder from the context menu (a folder = every file inside).
    page.keyboard.press("Escape")
    card(page, "Docs").locator(".card-main").click(button="right")
    page.locator("#context-menu .menu-item", has_text="Tags…").click()
    page.wait_for_selector("#tag-dialog[open]")
    check("For 1 file" in text(page, "#tag-for"), text(page, "#tag-for"))
    page.fill("#tag-input", "kids")
    page.keyboard.press("Enter")
    wait_until(page, "document.getElementById('tag-status').textContent.includes('Added')")
    check("“Kids”" in text(page, "#tag-status"), f"existing spelling reused: {text(page, '#tag-status')}")
    page.click("#tag-close")

    # The tag browser: every tag with its count; filtering is a flat view.
    page.click("#btn-tag-cloud")
    cloud = page.eval_on_selector_all("#tag-cloud .cloud-tag", "bs => bs.map(b => b.getAttribute('aria-label'))")
    check(sorted(cloud) == ["Beach Day, 2 files", "Kids, 3 files"], f"cloud: {cloud}")
    page.locator(".cloud-tag", has_text=re.compile("^Kids")).click()
    wait_until(page, "document.getElementById('breadcrumbs').textContent.includes('Tag “Kids”')")
    check(text(page, "#tag-count") == "1", "the Tags button counts the chosen tag")
    labels = page.locator(".card.file .card-label").all_inner_texts()
    check(sorted(labels) == ["Docs/report.pdf", "cover.png", "notes.txt"], f"filtered: {labels}")
    check(page.locator(".card.folder").count() == 0, "no folders in a tag view")
    # Search inside the tag view.
    page.fill("#search", "report")
    wait_until(page, "document.querySelectorAll('.card.file').length === 1")
    check("Search “report”" in text(page, "#breadcrumbs"), text(page, "#breadcrumbs"))
    page.fill("#search", "")
    page.screenshot(path=str(SHOTS / "tags-filter.png"))
    # List view shows chips too.
    page.click("#view-list")
    check(page.locator("#file-rows .tag-chip").count() >= 3, "chips in the list view")
    page.click("#view-grid")
    page.click("#tag-bar-clear")
    wait_until(page, "document.querySelectorAll('.card.folder').length > 0", message="back to folders")
    check(not visible(page, "#tag-count"), "badge gone with the filter")

    # Tags follow a copy (new id) and are dropped on delete.
    cid = id_of(page, "cover.png")
    page.evaluate(f"""(() => {{
        const e = window.__mock.entries.find(x => x.id === {json.dumps(cid)});
        return e.tags;
    }})()""")
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    page.keyboard.press("Control+c")
    open_folder(page, "Family")
    page.keyboard.press("Control+v")
    wait_message(page, "Copied 1 file")
    check(chips_of(page, "cover.png") == ["Beach Day", "Kids"], "the copy keeps its tags")


@scenario
def c11_tags_manage_rename_delete_and_problems(page):
    page.evaluate("""(() => {
        for (const e of window.__mock.entries) {
            if (e.name.startsWith('Vacation/2023/')) e.tags = ['Summer'];
            if (e.name === 'cover.png') e.tags = ['Summer', 'Best'];
        }
    })()""")
    unlock(page)
    page.click("#view-grid")
    # "Manage tags…" lives in the tag browser (the navbar has one Tags button).
    page.click("#btn-tag-cloud")
    check(visible(page, "#btn-tags") and text(page, "#btn-tags") == "Manage tags…", "Manage tags link")
    page.click("#btn-tags")
    page.wait_for_selector("#tags-dialog[open]")
    rows = page.locator("#tags-all .tag-row").all_inner_texts()
    check(len(rows) == 2 and "Summer" in rows[1] and "3 files" in rows[1], f"rows: {rows}")
    # Rename Summer -> "Sun"; bad names are refused before sending.
    page.locator("#tags-all .tag-row", has_text="Summer").locator("button", has_text="Rename").click()
    page.fill(".tag-rename-input", "   ")
    page.keyboard.press("Enter")
    check("empty" in text(page, "#tags-error"), text(page, "#tags-error"))
    page.fill(".tag-rename-input", "Sun")
    page.keyboard.press("Enter")
    wait_until(page, "document.getElementById('tags-status').textContent.includes('Renamed')")
    check("on 3 files" in text(page, "#tags-status"), text(page, "#tags-status"))
    check(mock_calls(page, "tags_rename")[-1]["args"] == {"from": "Summer", "to": "Sun"}, "rename request")
    # Delete "Best": asks inline, Keep has the focus.
    page.locator("#tags-all .tag-row", has_text="Best").locator("button", has_text="Delete").click()
    check(page.evaluate("document.activeElement.textContent") == "Keep", "the safe choice has the focus")
    check("The files stay" in text(page, "#tags-all"), "says the files stay")
    page.locator("#tags-all button", has_text=re.compile("^Delete$")).click()
    wait_until(page, "document.getElementById('tags-status').textContent.includes('Deleted the tag')")
    check(mock_calls(page, "tags_delete")[-1]["args"] == {"tag": "Best"}, "delete request")
    # A rename that fails in Rust shows the friendly error with details.
    page.evaluate("window.__mock.entries.forEach(e => { if (e.tags) e.tags = e.tags.filter(t => t !== 'Sun'); })")
    page.locator("#tags-all .tag-row", has_text="Sun").locator("button", has_text="Rename").click()
    page.fill(".tag-rename-input", "Sol")
    page.keyboard.press("Enter")
    wait_until(page, "document.getElementById('tags-error').textContent.includes('There is no tag')")
    check(page.get_attribute("#tags-error", "data-code") == "not-found", "stable code on the element")
    page.click("#tags-close")
    left = page.eval_on_selector_all("#tag-cloud .cloud-tag", "bs => bs.map(b => b.dataset.tag)")
    check(left == [], f"after the changes: {left}")
    check(not visible(page, "#btn-tags"), "nothing left to manage")

    # Tags written by a newer Pyxis: shown, but read-only, with a notice.
    page.evaluate("""window.__mock.tagsReadOnly = true; window.__mock.tagsProblem = {
        code: 'unsupported-version', message: 'The tags were saved by a newer version of Pyxis.',
        hint: 'Update Pyxis to change tags. Your files are fine.', detail: 'tags version 2' }""")
    page.evaluate("window.__mock.entries.find(e => e.name === 'cover.png').tags = ['Sun']")
    page.click("#btn-lock")
    unlock(page)
    check(visible(page, "#tags-note") and "newer version" in text(page, "#tags-note"), "tags notice shown")
    check(page.locator("#fm-tags").is_disabled(), "tag editing disabled when read-only")
    check(chips_of(page, "cover.png") == ["Sun"], "tags still shown")


@scenario
def c11_errors_friendly_with_details(page):
    # Wrong password: message + hint, the detail folded away, field cleared.
    page.click("#btn-pick")
    page.fill("#password", "wrong one")
    page.click("#btn-password-go")
    wait_until(page, "document.getElementById('password-error').dataset.code === 'wrong-password'")
    err = text(page, "#password-error")
    check("Wrong password" in err and "Caps Lock" in err, f"plain words and advice: {err!r}")
    check(page.locator("#password-error details").count() == 1, "technical details present")
    check(not page.locator("#password-error details").evaluate("d => d.open"), "folded by default")
    check(page.input_value("#password") == "", "wrong password cleared")
    page.locator("#password-error summary").click()
    check("wrong-password:" in text(page, "#password-error code"), "code shown in the details")
    # Each kind of failure keeps its code and words.
    cases = [
        ("unsupported-version", "made by a newer version", "Update Pyxis"),
        ("damaged", "integrity check", "backup"),
        ("disk-full", "The disk is full.", "Free some space"),
        ("permission-denied", "permission denied", "permissions"),
    ]
    for code, message, hint in cases:
        page.evaluate(f"window.__mock.unlockFails = [{json.dumps(code)}, {json.dumps(message)}, {json.dumps(hint)}, 'os detail']")
        page.fill("#password", PASSWORD)
        page.click("#btn-password-go")
        wait_until(page, f"document.getElementById('password-error').dataset.code === {json.dumps(code)}",
                   message=code)
        err = text(page, "#password-error")
        check(message in err and hint in err and "/home" not in err, f"{code}: {err!r}")
    page.evaluate("window.__mock.unlockFails = null")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    check(text(page, "#password-error") == "", "error cleared on success")

    # The vault changed on disk while open: the next listing says so.
    page.evaluate("window.__mock.vaultChanged = true")
    page.click("#view-grid")
    card(page, "notes.txt").click()
    page.keyboard.press("Delete")
    page.wait_for_selector("#delete-dialog[open]")
    page.click("#delete-ok")
    # A serious error: the red alert box (role=alert, ⚠), not grey status text.
    wait_until(page, "document.getElementById('vault-alert').dataset.code === 'vault-changed'",
               message=f"vault-changed shown; got {text(page, '#vault-message')!r}")
    msg = text(page, "#vault-alert-body")
    check(msg.startswith("The vault was changed by another program") and "Lock and unlock" in msg, msg)
    check(page.get_attribute("#vault-alert", "role") == "alert", "announced at once")
    check(text(page, "#vault-message") == "", "not also in the status line")
    page.screenshot(path=str(SHOTS / "error-vault-changed.png"))
    page.evaluate("window.__mock.vaultChanged = false")
    # A plain-string error (older code path) still reads well, no details.
    page.evaluate("window.__mock.unlocked = false")
    page.keyboard.press("Control+Shift+n")
    page.wait_for_selector("#name-dialog[open]")
    page.fill("#name-input", "X")
    page.keyboard.press("Enter")
    wait_until(page, "document.body.textContent.includes('The vault is locked')", message="string error shown")


@scenario
def c11_argon2_picker_create_and_change_password(page):
    page.evaluate("window.__mock.pickKind = 'empty'; window.__mock.benchmarkMs = 400")
    page.click("#btn-new")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(visible(page, "#kdf-strength"), "picker shown when creating")
    wait_until(page, "document.getElementById('kdf-strength').options.length === 4", message="presets loaded")
    check(page.input_value("#kdf-strength") == "balanced", "Balanced is the default")
    opts = page.locator("#kdf-strength option").all_inner_texts()
    check(opts == ["Low", "Balanced (recommended)", "High", "Paranoid"], f"options: {opts}")
    check(text(page, "#kdf-numbers") == "Argon2id: 64 MiB memory · 3 passes · 1 lane", text(page, "#kdf-numbers"))
    # Measuring runs in Rust off the UI thread; the page says so meanwhile
    # and stays usable (typing works while it measures).
    check("Measuring" in text(page, "#kdf-estimate"), text(page, "#kdf-estimate"))
    page.fill("#password", "typing while measuring")
    wait_until(page, "document.getElementById('kdf-estimate').textContent.includes('about 0.4 s')",
               message="estimate shown")
    page.select_option("#kdf-strength", "low")
    check("cheap" in text(page, "#kdf-warnings"), "Low warns")
    check("19 MiB memory · 2 passes" in text(page, "#kdf-numbers"), text(page, "#kdf-numbers"))
    page.select_option("#kdf-strength", "paranoid")
    w = text(page, "#kdf-warnings")
    check("1 GiB" in w and "little free memory" in w, f"Paranoid warns about memory: {w!r}")
    check("about 8.5 s" in text(page, "#kdf-estimate"), f"scaled estimate: {text(page, '#kdf-estimate')}")
    page.screenshot(path=str(SHOTS / "create-strength-picker.png"))
    page.select_option("#kdf-strength", "high")
    page.fill("#password", PASSWORD)
    page.fill("#password-confirm", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    check(mock_calls(page, "create_vault")[-1]["args"]["strength"] == "high", "the preset NAME is sent")
    check(page.evaluate("window.__mock.benchmarks") == 1, "measured once")

    # Settings → About shows it; Change password can change it.
    open_settings(page)
    wait_until(page, "document.getElementById('about-list').textContent.includes('Unlock strength')")
    about = text(page, "#about-list")
    check("High" in about and "256 MiB" in about, f"about: {about!r}")
    page.click("#set-change-password")
    page.wait_for_selector("#pw-dialog[open]")
    wait_until(page, "document.getElementById('pw-kdf').options.length === 5", message="keep + 4 presets")
    check(page.input_value("#pw-kdf") == "", "keeps the current setting by default")
    check("(High)" in page.locator("#pw-kdf option").first.inner_text(), "the keep option names it")
    page.fill("#pw-current", PASSWORD)
    page.fill("#pw-new", "another long password")
    page.fill("#pw-confirm", "another long password")
    page.select_option("#pw-kdf", "low")
    page.keyboard.press("Enter")
    page.wait_for_selector("#pw-done:not(.hidden)")
    check(mock_calls(page, "change_password")[-1]["args"]["strength"] == "low", "new strength sent")
    check(page.evaluate("window.__mock.strength") == "low", "changed")
    check(page.evaluate("window.__mock.benchmarks") == 1, "the measurement is cached for the session")
    page.click("#pw-cancel")
    # Rekey keeps it, and says so.
    open_settings(page)
    page.click("#set-rekey")
    page.wait_for_selector("#rekey-dialog[open]")
    check("unlock strength (Argon2 settings) stays the same" in text(page, "#rekey-dialog"), "rekey says so")
    page.click("#rekey-cancel")
    # A plain change keeps the strength (null is sent).
    open_settings(page)
    page.click("#set-change-password")
    wait_until(page, "document.getElementById('pw-kdf').options.length === 5")
    page.fill("#pw-current", "another long password")
    page.fill("#pw-new", "a third long password")
    page.fill("#pw-confirm", "a third long password")
    page.keyboard.press("Enter")
    page.wait_for_selector("#pw-done:not(.hidden)")
    check(mock_calls(page, "change_password")[-1]["args"].get("strength") is None, "keep = nothing sent")
    check(page.evaluate("window.__mock.strength") == "low", "unchanged")


# ---- Step 11d: drag feedback and the tag browser ----------------------------------------


def record_drag_image(page):
    """Wraps DataTransfer.setDragImage to remember what the page asked for."""
    page.evaluate("""(() => {
        const real = DataTransfer.prototype.setDragImage;
        DataTransfer.prototype.setDragImage = function (node, x, y) {
            const card = node.querySelector('.drag-ghost-card');
            window.__ghost = { cls: node.className, x, y, badge: node.textContent,
                pad: getComputedStyle(node).paddingTop, cardW: card ? card.getBoundingClientRect().width : 0,
                opacity: card ? getComputedStyle(card).opacity : '1' };
            return real.call(this, node, x, y);
        };
    })()""")


@scenario
def d11_drag_feedback_names_the_target(page):
    unlock(page)
    page.click("#view-grid")
    record_drag_image(page)
    card(page, "notes.txt").click()
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    drag_start(page, card(page, "notes.txt"))
    wait_until(page, "!document.getElementById('drag-status').classList.contains('hidden')", message="status shown")
    check(text(page, "#drag-status") == "Drag onto a folder to move 2 files (hold Ctrl to copy)", text(page, "#drag-status"))
    g = page.evaluate("window.__ghost")
    check(g and "drag-ghost" in g["cls"] and g["badge"].endswith("2"), f"small ghost with a count badge: {g}")
    check(g["x"] == 0 and g["y"] == 0 and g["pad"] == "18px", f"ghost hangs to the lower-right of the pointer: {g}")
    check(g["cardW"] <= 60 and float(g["opacity"]) < 1, f"small and semi-transparent: {g}")
    check(page.locator(".drag-ghost").count() == 0, "the ghost element is removed right away")
    # Over a tree folder: highlighted, named in the tip above it and in the status line.
    drag_over(page, tree_row(page, "Family"))
    wait_until(page, "document.getElementById('drag-status').textContent === 'Move 2 files to: Family'",
               message=f"status names the folder; got {text(page, '#drag-status')!r}")
    row = tree_row(page, "Family")
    check("drop-target" in (row.get_attribute("class") or ""), "tree row highlighted")
    outline = row.evaluate("n => getComputedStyle(n).outlineColor")
    check(outline == "rgb(251, 191, 36)", f"strong amber outline (not the selection blue): {outline}")
    check(visible(page, "#drag-tip") and text(page, "#drag-tip") == "Move here → Family", text(page, "#drag-tip"))
    tip = page.locator("#drag-tip").bounding_box()
    rb = row.bounding_box()
    check(tip["y"] + tip["height"] <= rb["y"] + 1, f"tip sits above the row, away from the ghost: {tip} {rb}")
    page.screenshot(path=str(SHOTS / "drag-feedback-tree.png"))
    # Over a folder card in the grid: same treatment, live update.
    drag_over(page, card(page, "Docs"))
    wait_until(page, "document.getElementById('drag-status').textContent === 'Move 2 files to: Docs'",
               message="status follows the pointer")
    check("drop-target" in card(page, "Docs").get_attribute("class"), "folder card highlighted")
    check("drop-target" not in (tree_row(page, "Family").get_attribute("class") or ""), "old target un-highlighted")
    check(text(page, "#drag-tip") == "Move here → Docs", text(page, "#drag-tip"))
    # Over nothing: the line says so and the tip goes.
    box = page.locator("#status-slot").bounding_box()  # (items selected: the summary is hidden)
    page.mouse.move(box["x"] + 5, box["y"] + 3)
    page.mouse.move(box["x"] + 9, box["y"] + 3)
    wait_until(page, "document.getElementById('drag-status').textContent.startsWith('Drag onto a folder')",
               message="no target")
    check(not visible(page, "#drag-tip"), "tip hidden away from targets")
    # Drop on the tree: moved, and every hint goes away.
    drag_over(page, tree_row(page, "Family"))
    page.mouse.up()
    wait_until(page, "['Family/notes.txt', 'Family/cover.png'].every(n => window.__mock.entries.some(e => e.name === n))",
               message="dropped")
    wait_until(page, "document.getElementById('drag-status').classList.contains('hidden')", message="status hidden")
    check(not visible(page, "#drag-tip") and page.locator(".drop-target").count() == 0, "no leftover highlight")
    # Reduced motion: the tip doesn't animate.
    page.emulate_media(reduced_motion="reduce")
    dur = page.evaluate("getComputedStyle(document.getElementById('drag-tip')).transitionDuration")
    check(dur in ("0s", "0s, 0s"), f"no animation with reduced motion: {dur}")


def tag_mock_vault(page, extra=0):
    page.evaluate(f"""(() => {{
        const set = (name, tags) => {{ const e = window.__mock.entries.find(x => x.name === name); e.tags = tags; }};
        set('cover.png', ['Beach']);
        set('Vacation/beach.jpg', ['Beach', 'Sea']);
        set('Family/kid.webp', ['Beach', 'Kids']);
        set('Vacation/2023/x1.jpg', ['Sea']);
        if ({extra}) set('Docs/report.pdf', Array.from({{ length: {extra} }}, (_, i) => 'zz' + String(i).padStart(4, '0')));
    }})()""")


def labels(page):
    return sorted(page.locator(".card.file .card-label").all_inner_texts())


@scenario
def d11_tag_browser_cloud_and_and_or(page):
    tag_mock_vault(page, extra=600)
    unlock(page)
    page.click("#view-grid")
    page.click("#btn-tag-cloud")
    check(page.get_attribute("#tab-tags", "aria-selected") == "true", "the toolbar button opens the Tags tab")
    check(page.evaluate("document.activeElement.id") == "tag-search", "focus in the tag search")
    check(not visible(page, "#folder-tree") and visible(page, "#tag-cloud"), "tags tab shown")
    n = page.locator("#tag-cloud .cloud-tag").count()
    check(n == 200 and "403 more" in text(page, "#tag-more"), f"capped at 200 of 603: {n} / {text(page, '#tag-more')}")
    # The count is ABOVE the cloud (seen before scrolling through 200 chips).
    check("603 tags · showing 200" in text(page, "#tag-cloud-note"), text(page, "#tag-cloud-note"))
    check(page.locator("#tag-cloud-note").bounding_box()["y"] < page.locator("#tag-cloud").bounding_box()["y"],
          "count line above the cloud")
    page.click("#tag-more")
    check(page.locator("#tag-cloud .cloud-tag").count() == 400, "Show more adds 200")
    beach = page.locator(".cloud-tag", has_text=re.compile("^Beach"))
    check(beach.get_attribute("aria-label") == "Beach, 3 files", beach.get_attribute("aria-label"))
    lvl = lambda loc: int(re.search(r"cloud-(\d)", loc.get_attribute("class")).group(1))
    kids = page.locator(".cloud-tag", has_text=re.compile("^Kids"))
    check(lvl(beach) > lvl(kids), "more-used tags are bigger")
    check(page.locator(".cloud-tag", has_text="Beach").evaluate("b => b.tagName") == "BUTTON", "real buttons")
    page.fill("#tag-search", "bEa")
    shown = page.eval_on_selector_all("#tag-cloud .cloud-tag", "bs => bs.map(b => b.dataset.tag)")
    check(shown == ["Beach"], f"search narrows the cloud: {shown}")
    page.fill("#tag-search", "nope")
    check("No tag matches “nope”" in text(page, "#tag-cloud-note"), text(page, "#tag-cloud-note"))
    page.fill("#tag-search", "")

    # One tag: every file with it, across folders, thumbnails as usual.
    page.locator(".cloud-tag", has_text=re.compile("^Beach")).click()
    wait_until(page, "document.getElementById('breadcrumbs').textContent.includes('Tag “Beach”')")
    check(labels(page) == ["Family/kid.webp", "Vacation/beach.jpg", "cover.png"], f"Beach: {labels(page)}")
    check(page.locator(".card.folder").count() == 0, "a flat result view")
    wait_until(page, "[...document.querySelectorAll('.card.kind-image img.thumb-img')].some(i => i.complete && i.naturalWidth > 0)",
               message="thumbnails load in the tag view")
    check(visible(page, "#tag-bar") and "Beach" in text(page, "#tag-bar-chips"), "tag bar shown")
    check(text(page, "#tag-count") == "1", "the Tags button counts the chosen tag")
    check(page.get_attribute(".cloud-tag.chosen", "aria-pressed") == "true", "chosen tag is pressed")
    # Two tags: AND by default, then OR.
    page.locator(".cloud-tag", has_text=re.compile("^Sea")).click()
    wait_until(page, "document.getElementById('breadcrumbs').textContent.includes('Tags “Beach” and “Sea”')")
    check(labels(page) == ["Vacation/beach.jpg"], f"AND: {labels(page)}")
    check(text(page, "#tag-count") == "2", "badge: 2 tags")
    check(text(page, "#tag-mode-and") == "all" and text(page, "#tag-bar-and") == "all", "same words in both places")
    check("Match" in text(page, "#tag-bar-mode"), text(page, "#tag-bar-mode"))
    page.click("#tag-mode-or")
    wait_until(page, "document.getElementById('breadcrumbs').textContent.includes('“Beach” or “Sea”')")
    check(labels(page) == ["Family/kid.webp", "Vacation/2023/x1.jpg", "Vacation/beach.jpg", "cover.png"], f"OR: {labels(page)}")
    check(page.get_attribute("#tag-bar-or", "aria-pressed") == "true", "the tag bar shows the mode too")
    page.screenshot(path=str(SHOTS / "tag-browser.png"))

    # Selection, rubber band and the context menu work in the result view.
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])  # a plain click opens the viewer
    card(page, "Vacation/beach.jpg").locator(".card-main").click(modifiers=["Control"])
    check("2 selected" in text(page, "#fm-count"), "click + Ctrl+click select")
    card(page, "cover.png").locator(".card-main").click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    check(any(i.startswith("Tags…") for i in page.locator("#context-menu .menu-item").all_inner_texts()), "context menu")
    page.keyboard.press("Escape")
    page.keyboard.press("Escape")
    start = grid_gap_point(page)
    second = page.locator("#grid .card").nth(1).bounding_box()
    band(page, start, {"x": second["x"] + second["width"] * 0.6, "y": second["y"] + second["height"] * 0.6})
    check(len(selected_keys(page)) >= 1, f"rubber band selects in the tag view: {selected_keys(page)}")
    page.keyboard.press("Escape")

    # Remove a tag from the bar; then clicking the last chosen tag in the
    # cloud clears the filter.
    page.locator("#tag-bar-chips .tag-chip", has_text="Sea").click()
    wait_until(page, "document.querySelectorAll('.card.file').length === 3", message="back to Beach only")
    page.locator(".cloud-tag.chosen").click()
    wait_until(page, "document.querySelectorAll('.card.folder').length > 0", message="folders again")
    check(not visible(page, "#tag-bar") and page.locator(".cloud-tag.chosen").count() == 0, "all in sync")
    check(not visible(page, "#tag-count"), "no badge without a filter")
    # Clear goes back to the folder.
    page.locator(".cloud-tag", has_text=re.compile("^Kids")).click()
    chosen = page.eval_on_selector_all(".cloud-tag.chosen", "bs => bs.map(b => b.dataset.tag)")
    check(chosen == ["Kids"], f"Kids chosen: {chosen}")
    page.click("#tag-bar-clear")
    wait_until(page, "document.querySelectorAll('.card.folder').length > 0", message="Clear = back")

    # Tabs by keyboard, and only the tab name is stored.
    page.focus("#tab-tags")
    page.keyboard.press("ArrowLeft")
    check(page.get_attribute("#tab-folders", "aria-selected") == "true" and visible(page, "#folder-tree"), "← to Folders")
    page.keyboard.press("ArrowRight")
    check(page.get_attribute("#tab-tags", "aria-selected") == "true", "→ to Tags")
    stored = page.evaluate("JSON.stringify(localStorage)")
    check("Beach" not in stored and "zz0" not in stored and "Kids" not in stored, f"no tag names stored: {stored}")
    check(page.evaluate("localStorage.getItem('pyxis.sidepanel.v1')") == '{"tab":"tags"}', "the tab is remembered")

    # Lock clears everything; the tab survives.
    page.locator(".cloud-tag", has_text=re.compile("^Beach")).click()
    page.fill("#tag-search", "be")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(page.locator("#tag-cloud li").count() == 0 and page.input_value("#tag-search") == "", "cloud emptied on Lock")
    check(page.locator("#tag-bar-chips *").count() == 0, "tag bar emptied")
    unlock(page)
    check(page.get_attribute("#tab-tags", "aria-selected") == "true", "Tags tab still open after unlocking")
    check(not visible(page, "#tag-bar") and page.locator(".card.folder").count() > 0, "no filter after unlocking")


@scenario
def d11_tag_browser_empty_states(page):
    unlock(page)
    page.click("#tab-tags")
    check("No tags yet" in text(page, "#tag-cloud-note"), text(page, "#tag-cloud-note"))
    check(page.locator("#tag-cloud li").count() == 0 and not visible(page, "#tag-more"), "nothing drawn")
    page.click("#tab-folders")
    check(visible(page, "#folder-tree") and page.locator("#tree-rows .tree-row").count() > 0, "folders tab redrawn")


# ---- Worker 1 layout: scrolling, layout shift, narrow windows (report H1, H2, H5, M1, M2, M9) ----


def top_of(page, sel):
    return page.evaluate(f"document.querySelector({sel!r}).getBoundingClientRect().top")


def page_scrolls(page):
    """True if the PAGE (not the file list) could scroll."""
    return page.evaluate("document.scrollingElement.scrollHeight > innerHeight + 1 || window.scrollY !== 0")


@scenario
def w1_only_the_file_list_scrolls(page):
    page.set_viewport_size({"width": 1000, "height": 520})
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation", "2024", "Burst")
    card(page, "burst-01.jpg").locator(".card-main").click(modifiers=["Control"])
    check("1 selected" in text(page, "#fm-count"), "selected")
    area = page.evaluate("(() => { const a = document.getElementById('file-area');"
                         " return {sh: a.scrollHeight, ch: a.clientHeight, oy: getComputedStyle(a).overflowY}; })()")
    check(area["oy"] == "auto" and area["sh"] > area["ch"] + 100, f"the list itself scrolls: {area}")
    # Scroll the list right to the bottom (the mouse wheel over the list).
    page.mouse.move(700, 400)
    for _ in range(12):
        page.mouse.wheel(0, 400)
    wait_until(page, "(() => { const a = document.getElementById('file-area');"
               " return a.scrollTop + a.clientHeight >= a.scrollHeight - 2; })()", message="list scrolled to the end")
    check(not page_scrolls(page), "the page never scrolls")
    # Everything above the list is still on screen, where it was.
    for sel in ("#btn-add", "#btn-lock", "#search", "#sort-dir", "#view-grid", "#fm-move", "#fm-delete"):
        box = page.locator(sel).bounding_box()
        check(box and box["y"] >= 0 and box["y"] + box["height"] <= 520, f"{sel} visible after scrolling: {box}")
    page.screenshot(path=str(SHOTS / "w1-scrolled-bars-stay.png"))
    # The selection actions work from down here.
    page.click("#fm-move")
    page.wait_for_selector("#picker-dialog[open]")
    page.keyboard.press("Escape")
    # Keyboard focus moves still scroll the item into view (inside the list).
    card(page, "burst-12.jpg").locator(".card-main").focus()
    page.keyboard.press("Home")
    wait_until(page, "document.getElementById('file-area').scrollTop < 50", message="Home scrolls the list back up")
    check(not page_scrolls(page), "still no page scroll")
    # The side panel scrolls on its own, not with the list.
    check(page.evaluate("getComputedStyle(document.getElementById('tree-panel')).position") != "sticky", "no sticky hack")


@scenario
def w1_nothing_above_the_list_moves(page):
    unlock(page)
    page.click("#view-grid")
    # No empty gap under the navbar: the status line follows it directly.
    gap = page.evaluate("document.getElementById('status-slot').getBoundingClientRect().top"
                        " - document.querySelector('.navbar').getBoundingClientRect().bottom")
    check(0 <= gap <= 12, f"no empty gap under the navbar: {gap}px")
    check(not visible(page, "#message-card"), "no message card while there is no message")
    list_top = top_of(page, "#file-area")
    summary_box = page.locator("#summary").bounding_box()
    # Selecting swaps the summary for the actions in the SAME slot.
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    check(visible(page, "#fm-bar") and not visible(page, "#summary"), "actions replace the summary")
    check(top_of(page, "#file-area") == list_top, "selecting does not push the list down")
    bar = page.locator("#fm-bar").bounding_box()
    check(abs(bar["y"] - summary_box["y"]) < 20, f"same slot: {bar} vs {summary_box}")
    # Many selected in a narrow window: the bar scrolls sideways, never wraps.
    page.set_viewport_size({"width": 560, "height": 700})
    check(page.locator("#status-slot").bounding_box()["height"] == 34, "the slot keeps its height")
    page.set_viewport_size({"width": 1280, "height": 800})
    page.keyboard.press("Escape")
    check(visible(page, "#summary") and top_of(page, "#file-area") == list_top, "summary back, list unmoved")
    # Progress floats over the bottom instead of pushing the list.
    page.evaluate("window.__mock.importStepMs = 300; window.__mock.folderFiles = ['F/1', 'F/2', 'F/3', 'F/4']")
    page.click("#btn-add-folder")
    wait_until(page, "!document.getElementById('progress-box').classList.contains('hidden')", message="progress shown")
    check(top_of(page, "#file-area") == list_top, "progress does not push the list")
    dock = page.locator("#status-dock").bounding_box()
    check(dock["y"] > 400, f"progress floats at the bottom: {dock}")
    page.click("#btn-cancel")
    wait_until(page, "document.getElementById('vault-message').textContent.length > 0", message="message after cancel")
    # The message: a floating card with ✕, again without moving anything.
    check(visible(page, "#message-card") and top_of(page, "#file-area") == list_top, "message floats")
    page.click("#message-close")
    check(not visible(page, "#message-card") and text(page, "#vault-message") == "", "✕ dismisses it")
    # The list has room to scroll its last row clear of the dock.
    pad = page.evaluate("parseFloat(getComputedStyle(document.getElementById('file-area')).paddingBottom)")
    check(pad >= 90, f"bottom padding under the last row: {pad}")


@scenario
def w1_narrow_window_more_menu_and_one_row(page):
    page.set_viewport_size({"width": 800, "height": 600})
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation", "2024", "Day trip")
    # One row each: no staircase.
    tb = page.locator(".toolbar").bounding_box()
    nb = page.locator(".navbar").bounding_box()
    check(tb["height"] < 50, f"toolbar is one row: {tb}")
    check(nb["height"] < 60, f"navbar is one row: {nb}")
    check(top_of(page, "#file-area") < 200, f"less chrome before the first file: {top_of(page, '#file-area')}")
    wide = page.evaluate("""[...document.querySelectorAll('#screen-vault *')]
        .filter(e => e.getBoundingClientRect().right > innerWidth + 1 && e.offsetParent && !e.closest('#file-area'))
        .map(e => e.id || e.className || e.tagName).slice(0, 8)""")
    check(not wide, f"nothing sticks out at 800px: {wide}")
    # Deep folder: the breadcrumbs show the end of the path, readable.
    check(page.locator(".crumb[aria-current='page']").is_visible(), "current folder crumb visible")
    check(page.locator(".crumb[aria-current='page']").inner_text() == "Day trip", "full name of the current folder")
    # Secondary actions are in "⋯ More"; Add files, Settings, Lock stay.
    for sel in ("#btn-add-folder", "#btn-new-folder", "#btn-slideshow"):
        check(not visible(page, sel), f"{sel} moved into the menu")
    for sel in ("#btn-add", "#btn-more", "#btn-settings", "#btn-lock"):
        check(visible(page, sel), f"{sel} stays")
    # Keyboard: ↓ opens on the first item, arrows move, Esc closes and returns.
    page.focus("#btn-more")
    page.keyboard.press("ArrowDown")
    check(visible(page, "#more-menu") and page.get_attribute("#btn-more", "aria-expanded") == "true", "menu open")
    check(page.evaluate("document.activeElement.textContent") == "Add folder…", "focus on the first item")
    page.keyboard.press("ArrowDown")
    check(page.evaluate("document.activeElement.textContent") == "New folder…", "↓ moves")
    page.keyboard.press("ArrowUp")
    page.keyboard.press("ArrowUp")
    check("Slideshow" in page.evaluate("document.activeElement.textContent"), "↑ wraps to the end")
    before = selected_count(page)
    page.keyboard.press("Escape")
    check(not visible(page, "#more-menu") and page.evaluate("document.activeElement.id") == "btn-more",
          "Esc closes and gives the focus back")
    check(selected_count(page) == before and visible(page, "#tree-panel") is not None, "Esc did nothing else")
    # Enter on an item runs the real command (New folder… opens its dialog here).
    page.keyboard.press("Enter")
    page.keyboard.press("ArrowDown")
    page.keyboard.press("Enter")
    page.wait_for_selector("#name-dialog[open]")
    check(not visible(page, "#more-menu"), "menu closed after choosing")
    page.keyboard.press("Escape")
    # A click elsewhere closes it; while busy its items are disabled like the buttons.
    page.click("#btn-more")
    page.mouse.click(400, 500)
    check(not visible(page, "#more-menu"), "click outside closes")
    page.evaluate("window.__mock.importStepMs = 600; window.__mock.folderFiles = ['F/1', 'F/2', 'F/3', 'F/4', 'F/5']")
    page.click("#btn-add")
    wait_until(page, "!document.getElementById('progress-box').classList.contains('hidden')", message="busy")
    page.click("#btn-more")
    check(page.locator("#more-menu .menu-item").first.is_disabled(), "menu items disabled while busy")
    page.keyboard.press("Escape")
    wait_until(page, "document.getElementById('progress-box').classList.contains('hidden')", timeout=10, message="import done")
    page.screenshot(path=str(SHOTS / "w1-narrow-800.png"))
    # Wide again: the menu button goes, the buttons come back.
    page.set_viewport_size({"width": 1280, "height": 800})
    check(not visible(page, "#btn-more") and visible(page, "#btn-new-folder"), "buttons back when wide")


@scenario
def w1_big_window_uses_the_space(page):
    page.set_viewport_size({"width": 1920, "height": 1080})
    unlock(page)
    page.click("#view-grid")
    w = page.locator("#grid .card").first.bounding_box()["width"]
    check(w > 190, f"bigger cards on a big screen: {w}px")
    check(visible(page, "#btn-tree .wide-only"), "the sidebar button has its word")
    bottom = page.evaluate("document.getElementById('file-area').getBoundingClientRect().bottom")
    check(bottom > 1040, f"the list reaches the bottom of the window: {bottom}")
    check(not page_scrolls(page), "no page scroll")


@scenario
def w1_sort_direction_up_and_sidebar_buttons(page):
    unlock(page)
    page.click("#view-grid")
    # Sort direction: words, not an arrow like "Up one folder" (M9).
    check(text(page, "#sort-dir") == "A→Z", text(page, "#sort-dir"))
    check("A to Z" in page.get_attribute("#sort-dir", "aria-label"), page.get_attribute("#sort-dir", "aria-label"))
    page.click("#sort-dir")
    check(text(page, "#sort-dir") == "Z→A", "descending by name")
    page.select_option("#sort-key", "size")
    check(text(page, "#sort-dir") == "9→0", "largest first by size")
    page.click("#sort-dir")
    check(text(page, "#sort-dir") == "0→9" and "smallest first" in page.get_attribute("#sort-dir", "aria-label"),
          "smallest first")
    page.select_option("#sort-key", "name")
    check(text(page, "#btn-up") != text(page, "#sort-dir"), "the two buttons look different")
    # Up: invisible (keeps its space) at the top level, visible inside a folder.
    check(page.evaluate("getComputedStyle(document.getElementById('btn-up')).visibility") == "hidden", "no Up at the top")
    crumbs_x = page.locator("#breadcrumbs").bounding_box()["x"]
    open_folder(page, "Vacation")
    # (The "↰" glyph became a drawn folder-up icon in the accessibility pass.)
    check(visible(page, "#btn-up") and visible(page, "#btn-up .ico-folder-up"), "Up shown in a folder")
    check(page.locator("#breadcrumbs").bounding_box()["x"] == crumbs_x, "the breadcrumbs did not move")
    page.click("#btn-up")
    # Sidebar toggle: a drawn icon, pressed = filled.
    pressed_bg = page.evaluate("getComputedStyle(document.getElementById('btn-tree')).backgroundColor")
    page.click("#btn-tree")
    time.sleep(0.2)
    check(page.get_attribute("#btn-tree", "aria-pressed") == "false", "sidebar hidden")
    off_bg = page.evaluate("getComputedStyle(document.getElementById('btn-tree')).backgroundColor")
    check(pressed_bg != off_bg, f"pressed state is a filled background: {pressed_bg} vs {off_bg}")
    page.click("#btn-tree")
    # The header shows the vault folder's name; the full path is the tooltip.
    check(text(page, "#vault-folder") == "test-vault", text(page, "#vault-folder"))
    check(page.get_attribute("#vault-folder", "title") == "/home/user/test-vault", "full path as tooltip")
    # Tags: ONE control in the navbar (M2), and no "All tags" wording (M1).
    navbar_tag_controls = page.evaluate("""[...document.querySelectorAll('.navbar *')]
        .filter(e => /tag/i.test(e.id) && e.offsetParent && (e.tagName === 'BUTTON' || e.tagName === 'SELECT'))
        .map(e => e.id)""")
    check(navbar_tag_controls == ["btn-tag-cloud"], f"one tag control: {navbar_tag_controls}")
    check("All tags" not in page.content(), "no ambiguous 'All tags' anywhere")


# ---- Accessibility and visual polish (UI review: M3, M9, M12, M13, L1-L3, L5, L8) ----
# The axe-core scan is a dev-only extra: `npm ci` in ui-test/ installs it into
# ui-test/node_modules (git-ignored, never shipped). Without it, that one
# scenario prints a note and checks the rest by hand.

AXE_JS = HERE / "node_modules" / "axe-core" / "axe.min.js"
# Rules we knowingly don't meet yet, with the reason:
#   nested-interactive: a grid card / list row is one keyboard item (role
#     option/row) holding a tick box and an open button that are mouse-only
#     (tabindex -1). Making them plain elements is a bigger browser.js change.
# ("region" was skipped too until the merge of the three UI-review fixes:
#  the toasts now float in the dock inside <main>, and the context menu moved
#  into the vault screen's <main>, so every screen passes it.)
AXE_SKIP = ["nested-interactive"]


def axe_violations(page):
    """Runs axe-core in the page (page.evaluate is not limited by the CSP) and
    returns [(rule id, impact, first targets)] for every violation."""
    page.evaluate(AXE_JS.read_text())
    return page.evaluate("""async (skip) => {
        const rules = Object.fromEntries(skip.map((id) => [id, { enabled: false }]));
        const r = await axe.run(document, { resultTypes: ["violations"], rules });
        return r.violations.map((v) => [v.id, v.impact, v.nodes.slice(0, 3).map((n) => n.target.join(" "))]);
    }""", AXE_SKIP)


@scenario
def w3_axe_scan_of_every_screen(page):
    if not AXE_JS.exists():
        print("   NOTE: axe-core not installed (npm ci in ui-test/), scan skipped")
        return
    found = {}

    def scan(label):
        for rule, impact, where in axe_violations(page):
            found.setdefault(f"{label}: {rule} ({impact})", where)

    scan("start")
    page.click("#btn-pick")
    page.wait_for_selector("#screen-password:not(.hidden)")
    scan("unlock")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#grid .card').length > 0")
    scan("grid")
    page.click("#view-list")
    scan("list")
    page.click("#view-grid")
    page.click("#btn-settings")
    page.wait_for_selector("#settings-dialog[open]")
    scan("settings")
    page.keyboard.press("Escape")
    card(page, "cover.png").locator(".card-main").click(button="right")
    page.wait_for_selector("#context-menu:not(.hidden)")
    scan("context menu")
    page.keyboard.press("Escape")
    page.click("#tab-tags")
    scan("tag tab")
    page.click("#tab-folders")
    open_folder(page, "Vacation")
    page.locator(".card.kind-image .card-main").first.click()
    viewer_loaded(page)
    scan("viewer")
    page.click("#v-settings")
    page.wait_for_selector("#ss-dialog[open]")
    scan("slideshow settings")
    check(not found, "axe found: " + "; ".join(f"{k} at {v}" for k, v in found.items()))


@scenario
def w3_control_edges_icons_and_names(page):
    unlock(page)
    # M13: controls use the strong edge (#6b7894 = rgb(107, 120, 148)).
    strong = "rgb(107, 120, 148)"
    for sel in ["#search", "#sort-key", "#btn-add-folder", "#sort-dir", "#ss-loop"]:
        color = page.evaluate(f"getComputedStyle(document.querySelector('{sel}')).borderTopColor")
        check(color == strong, f"{sel} edge is {color}, wanted {strong}")
    # Checkboxes are drawn by CSS but stay real checkboxes.
    check(page.evaluate("getComputedStyle(document.getElementById('ss-loop')).appearance") == "none", "custom tick box")
    # L5: icons are our SVG files (CSS masks), and they really load.
    mask = page.evaluate("getComputedStyle(document.querySelector('#btn-settings .ico')).webkitMaskImage")
    check("icons/settings.svg" in mask, f"settings icon: {mask}")
    ok = page.evaluate("fetch('icons/lock.svg').then(r => r.ok && r.headers.get('content-type').includes('svg'))")
    check(ok, "icons are served")
    # Every visible button has a name a screen reader can say (text or aria-label).
    nameless = page.evaluate("""[...document.querySelectorAll('button')]
        .filter((b) => b.getClientRects().length)
        .filter((b) => !(b.getAttribute('aria-label') || b.textContent.trim()) ||
                       (!b.getAttribute('aria-label') && /^[^\\w]+$/u.test(b.textContent.trim())))
        .map((b) => b.id || b.className)""")
    check(not nameless, f"buttons with no real name: {nameless}")
    # M9: the two "↑" buttons say different things; the sort one says which way.
    check(page.get_attribute("#btn-up", "aria-label") == "Up one folder", "up")
    # Its name starts with what it shows (label in name), then says the order.
    check(page.get_attribute("#sort-dir", "aria-label").startswith("A→Z: Sorted A to Z"), "sort label")
    page.click("#sort-dir")
    check(page.get_attribute("#sort-dir", "aria-label").startswith("Z→A: Sorted Z to A"), "sort label follows")
    check("Click for A to Z" in page.get_attribute("#sort-dir", "title"), "tooltip")
    page.click("#sort-dir")
    # Toggles say they are on: view buttons and the tree toggle.
    check(page.get_attribute("#view-grid", "aria-pressed") == "true", "grid pressed")
    page.click("#view-list")
    time.sleep(0.2)
    check(page.get_attribute("#view-list", "aria-pressed") == "true"
          and page.get_attribute("#view-grid", "aria-pressed") == "false", "list pressed")
    bg = page.evaluate("getComputedStyle(document.getElementById('view-list')).backgroundColor")
    check(bg == "rgb(29, 43, 71)", f"L3: an 'on' toggle is filled, got {bg}")
    # The list's icon column has a header name; list icons are drawn, not emoji.
    check(page.text_content("#file-table thead th.kind-col").strip() == "Kind", "kind column name")
    check(page.locator("#file-rows td.kind-ico-folder").count() > 0, "folder icon class")
    page.click("#view-grid")
    # L1: the unlock fields have names.
    page.click("#btn-lock")
    page.click("#btn-pick")
    check(page.get_attribute("#password", "aria-label") == "Password", "L1 password label")
    check(page.get_attribute("#password-confirm", "aria-label") == "Confirm password", "L1 confirm label")


@scenario
def w3_thumbnails_show_a_placeholder_until_loaded(page):
    unlock(page)
    open_folder(page, "Vacation", "2024")
    wait_until(page, "document.querySelectorAll('.card.kind-image .card-art.loaded').length > 0", message="thumbs load")
    # A loaded image hides its badge; a still-loading one shows the badge and shimmer.
    check(page.evaluate("""(() => {
        const art = document.querySelector('.card.kind-image .card-art.loaded');
        return getComputedStyle(art.querySelector('.type-badge')).display === 'none';
    })()"""), "loaded: badge hidden")
    page.evaluate("document.querySelector('.card.kind-image .card-art').classList.remove('loaded')")
    shown = page.evaluate("""(() => {
        const art = document.querySelector('.card.kind-image .card-art');
        return [getComputedStyle(art.querySelector('.type-badge')).display, getComputedStyle(art).animationName];
    })()""")
    check(shown[0] != "none" and shown[1] == "thumb-shimmer", f"loading: badge + shimmer, got {shown}")


@scenario
def w3_reduced_motion_everywhere(page):
    page.emulate_media(reduced_motion="reduce")
    unlock(page)
    # CSS: nothing animates or transitions.
    page.evaluate("document.querySelector('.card.kind-image .card-art')?.classList.remove('loaded')")
    durations = page.evaluate("""[...document.querySelectorAll('.card, .chrome, .card-art, #viewer-spinner')]
        .map((n) => getComputedStyle(n)).map((c) => [c.transitionDuration, c.animationDuration])""")
    check(all(t.split(",")[0].strip() == "0s" and a.split(",")[0].strip() in ("1e-05s", "0s") for t, a in durations),
          f"no motion: {durations[:4]}")
    spin = page.evaluate("getComputedStyle(document.getElementById('viewer-spinner')).animationName")
    check(spin == "none", f"spinner stands still: {spin}")
    after = page.evaluate("getComputedStyle(document.getElementById('viewer-spinner'), '::after').content")
    check("Loading" in after, f"spinner says Loading…: {after}")
    # The slideshow crossfade is off (the saved setting is kept).
    open_folder(page, "Vacation")
    page.locator(".card.kind-image .card-main").first.click()
    viewer_loaded(page)
    page.click("#v-settings")
    page.wait_for_selector("#ss-dialog[open]")
    check(visible(page, "#ss-motion-note"), "the dialog says why there is no fade")
    check(page.input_value("#ss-transition") == "crossfade", "setting unchanged")
    page.click("#ss-cancel")
    page.click("#v-play")
    wait_until(page, "!document.getElementById('ss-controls').classList.contains('hidden')", message="show runs")
    page.click("#ss-next")
    viewer_loaded(page)
    fade = page.evaluate("document.getElementById('stage').style.getPropertyValue('--fade')")
    check(fade == "0ms", f"no crossfade with reduced motion: {fade}")
    # Back to normal motion: the same slideshow fades again.
    page.emulate_media(reduced_motion="no-preference")
    page.click("#ss-next")
    viewer_loaded(page)
    fade = page.evaluate("document.getElementById('stage').style.getPropertyValue('--fade')")
    check(fade == "600ms", f"crossfade back: {fade}")


@scenario
def w3_fade_slider_in_seconds(page):
    unlock(page)
    open_folder(page, "Vacation")
    page.locator(".card.kind-image .card-main").first.click()
    viewer_loaded(page)
    page.click("#v-settings")
    page.wait_for_selector("#ss-dialog[open]")
    check(page.input_value("#ss-fade") == "0.6" and text(page, "#ss-fade-out") == "0.6 s", "600 ms shows as 0.6 s")
    check(not visible(page, "#ss-motion-note"), "no note without reduced motion")
    page.fill("#ss-fade", "1.5")
    check(text(page, "#ss-fade-out") == "1.5 s" and page.get_attribute("#ss-fade", "aria-valuetext") == "1.5 s", "readout")
    page.select_option("#ss-transition", "none")
    check(page.is_disabled("#ss-fade"), "no fade length without a fade")
    page.select_option("#ss-transition", "crossfade")
    page.click("#ss-save")
    stored = page.evaluate("""Object.values(localStorage).map((v) => { try { return JSON.parse(v); } catch { return null; } })
        .find((o) => o && 'transitionMs' in o)""")
    check(stored and stored["transitionMs"] == 1500, f"saved in ms: {stored}")
    # M3: "1:1" instead of a second "100%", and the fit modes report their state.
    check(text(page, "#v-actual") == "1:1", "1:1 button")
    page.click("#v-actual")
    check(page.get_attribute("#v-actual", "aria-pressed") == "true"
          and page.get_attribute("#v-fit", "aria-pressed") == "false", "mode pressed state")


@scenario
def w3_skip_link_and_focus_after_dialogs(page):
    unlock(page)
    # The first Tab on the vault screen shows "Skip to files"; Enter lands on a file.
    page.evaluate("document.activeElement.blur()")
    page.keyboard.press("Tab")
    check(page.evaluate("document.activeElement.id") == "skip-to-files", "skip link is first")
    box = page.locator("#skip-to-files").bounding_box()
    check(box and box["y"] >= 0, f"and visible while focused: {box}")
    page.keyboard.press("Enter")
    check(page.evaluate("!!document.activeElement.closest('#grid .card')"), "Enter → the files")
    off = page.locator("#skip-to-files").bounding_box()
    check(off["y"] < 0, "hidden again without focus")
    # Esc closes Settings and the focus goes back to the gear.
    page.focus("#btn-settings")
    page.keyboard.press("Enter")
    page.wait_for_selector("#settings-dialog[open]")
    page.keyboard.press("Escape")
    wait_until(page, "!document.getElementById('settings-dialog').open")
    wait_until(page, "document.activeElement && document.activeElement.id === 'btn-settings'",
               message="focus back on the Settings button")
    # Settings → Change password → Cancel: the focus doesn't fall onto <body>.
    page.click("#btn-settings")
    page.click("#set-change-password")
    page.wait_for_selector("#pw-dialog[open]")
    page.click("#pw-cancel")
    wait_until(page, "document.activeElement && document.activeElement !== document.body",
               message="focus not lost after a dialog opened from a dialog")
    # The selection count is announced.
    check(page.get_attribute("#fm-count", "aria-live") == "polite", "fm-count is a live region")
    check(page.get_attribute("#viewer-error", "role") == "alert", "viewer errors are announced")


# ---- UI review, worker 2: messages, wording and screen glitches -------------------


def css(page, sel, prop, pseudo=None):
    """A computed style value (pseudo: '::before' etc.)."""
    return page.evaluate(
        "([s, p, q]) => getComputedStyle(document.querySelector(s), q).getPropertyValue(p)",
        [sel, prop, pseudo])


@scenario
def w2_error_alert_box_is_red_announced_and_dismissible(page):
    """H3: a real error is a red ⚠ box with role=alert, not grey status text.
    It keeps the "Technical details" fold, can be dismissed, and the next
    normal message replaces it."""
    unlock(page)
    page.click("#view-grid")
    check(not visible(page, "#vault-alert"), "no box while nothing went wrong")
    page.evaluate("window.__mock.vaultChanged = true")
    card(page, "notes.txt").click()
    page.keyboard.press("Delete")
    page.wait_for_selector("#delete-dialog[open]")
    page.click("#delete-ok")
    wait_until(page, "document.getElementById('vault-alert').dataset.code === 'vault-changed'")
    check(visible(page, "#vault-alert") and visible(page, "#vault-alert .alert-icon"), "box with ⚠ shown")
    check(text(page, "#vault-alert .alert-icon") == "⚠", "the icon")
    check(page.get_attribute("#vault-alert", "role") == "alert", "role=alert")
    check(css(page, "#vault-alert", "border-left-color") == "rgb(248, 113, 113)", "red edge")
    check(css(page, "#vault-alert", "background-color") != "rgba(0, 0, 0, 0)", "filled box")
    body = text(page, "#vault-alert-body")
    check(not body.startswith("Error:"), f"no 'Error:' prefix: {body!r}")
    check("Lock and unlock" in body, "hint kept")
    check(page.locator("#vault-alert details.error-details").count() == 1, "Technical details kept")
    check(not page.locator("#vault-alert details").evaluate("d => d.open"), "folded")
    page.click("#vault-alert-close")
    check(not visible(page, "#vault-alert"), "✕ dismisses it")
    check(page.get_attribute("#vault-alert", "data-code") is None, "code cleared")
    # Show it again, then a normal message replaces it.
    page.evaluate("window.__mock.vaultChanged = true")
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])  # select, don't open
    page.click("#fm-delete")
    page.wait_for_selector("#delete-dialog[open]")
    page.click("#delete-ok")
    wait_until(page, "!document.getElementById('vault-alert').classList.contains('hidden')")
    page.evaluate("window.__mock.vaultChanged = false")
    open_folder(page, "Docs")
    page.click("#btn-slideshow")  # "No images in this folder…" (a normal message)
    wait_until(page, "document.getElementById('vault-message').textContent.includes('No images')")
    check(not visible(page, "#vault-alert"), "a new message replaces the old error")
    page.screenshot(path=str(SHOTS / "w2-alert-replaced.png"))


@scenario
def w2_indexing_never_says_empty_and_counts_nicely(page):
    """H4: while a big vault is indexed, no "This vault is empty" and no "Add
    files" hints; the counter reads "61 of 100,000 files (0%)"."""
    page.evaluate("window.__mock.indexing = { left: 100000 }")
    page.click("#btn-pick")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.getElementById('progress-label').textContent.startsWith('Indexing')")
    label = text(page, "#progress-label")
    check(re.fullmatch(r"Indexing… [\d,]+ of 100,000 files \(\d+%\)", label), f"formatted: {label!r}")
    note = text(page, "#empty-note")
    check("Reading the vault" in note and "empty" not in note.lower(), f"calm note: {note!r}")
    for sel in ("#empty-add", "#empty-add-folder"):
        check(not visible(page, sel), f"{sel} hidden while indexing")
    check(text(page, "#summary") == "", "no '0 files · 0 B' while reading")
    page.screenshot(path=str(SHOTS / "w2-indexing.png"))
    page.click("#btn-cancel")
    wait_until(page, "document.getElementById('summary').textContent.includes('not indexed yet')")
    check(re.search(r"[\d,]+ files? not indexed yet", text(page, "#summary")), text(page, "#summary"))
    check("(s)" not in text(page, "#summary"), "proper plurals")


@scenario
def w2_empty_states_have_real_buttons(page):
    """M8: an empty vault says so kindly and offers Add files / Add folder;
    no search results offer Clear search."""
    page.evaluate("window.__mock.pickKind = 'empty'; window.__mock.entries = []")
    page.click("#btn-new")
    page.fill("#password", PASSWORD)
    page.fill("#password-confirm", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.getElementById('empty-title').textContent === 'Your vault is empty'")
    check(visible(page, "#empty-add") and visible(page, "#empty-add-folder"), "both add buttons")
    check("drag files" in text(page, "#empty-text"), "mentions drag and drop")
    page.click("#empty-add")
    wait_until(page, "document.getElementById('vault-message').textContent.includes('Added')",
               message="the empty-state button imports like the toolbar one")
    page.fill("#search", "zzz-nothing")
    wait_until(page, "document.getElementById('empty-title').textContent === 'No files match your search'")
    check(visible(page, "#empty-clear-search") and not visible(page, "#empty-add"), "Clear search offered")
    page.click("#empty-clear-search")
    check(page.input_value("#search") == "", "search cleared")
    check(not visible(page, "#empty-note"), "files back")


@scenario
def w2_viewer_zoom_readout_vs_actual_size(page):
    """M3: the zoom read-out is a plain label; the actual-size button says
    1:1 (not a second "100%")."""
    unlock(page)
    page.click("#view-grid")
    open_folder(page, "Vacation", "2024")
    open_card(page, "img10.jpg")
    viewer_loaded(page)
    check(text(page, "#v-actual") == "1:1", text(page, "#v-actual"))
    # Named for screen readers; the name starts with the visible "1:1" (label in name).
    check(page.get_attribute("#v-actual", "aria-label") == "1:1 (actual size)", "named for screen readers")
    check(text(page, "#v-zoom-level").endswith("%") and text(page, "#v-zoom-level") != "100%", "fit < 100%")
    check(css(page, "#v-zoom-level", "border-top-width") == "0px", "read-out has no button border")
    page.keyboard.press("1")
    check(text(page, "#v-zoom-level") == "100%", "1 = actual size")
    check("active" in page.get_attribute("#v-actual", "class"), "1:1 lit")


@scenario
def w2_move_picker_no_red_before_a_choice(page):
    """M4: the Move picker opens with a neutral hint, not a red error."""
    unlock(page)
    page.click("#view-grid")
    card(page, "notes.txt").click()
    page.click("#fm-move")
    page.wait_for_selector("#picker-dialog[open]")
    check(text(page, "#picker-error") == "", "no red error before a pick")
    check(text(page, "#picker-hint") == "Choose a destination folder.", text(page, "#picker-hint"))
    check(page.locator("#picker-ok").is_disabled(), "Move here disabled until a folder is chosen")
    page.locator("#picker-tree [role=treeitem]", has_text="Docs").click()
    check(text(page, "#picker-error") == "" and not page.locator("#picker-ok").is_disabled(), "valid pick")
    check(text(page, "#picker-hint") == "", "hint gone")
    page.locator("#picker-tree [role=treeitem]").first.click()  # the top level = where it already is
    check("already" in text(page, "#picker-error"), "red only after an invalid click")
    page.keyboard.press("Escape")


@scenario
def w2_delete_dialog_names_the_items(page):
    """M11: the Delete dialog lists the first names (as text), "…and N more",
    a "Delete N items?" title and a red button that says what it does."""
    unlock(page)
    page.click("#view-grid")
    card(page, "notes.txt").click()  # (a click on a folder would open it)
    page.keyboard.press("Control+a")
    n = page.locator("#grid .card.selected").count()
    check(n == 8, f"8 items at the top level, got {n}")
    page.keyboard.press("Delete")
    page.wait_for_selector("#delete-dialog[open]")
    check(text(page, "#delete-title") == "Delete 8 items?", text(page, "#delete-title"))
    check(text(page, "#delete-ok") == "Delete 8 items", text(page, "#delete-ok"))
    names = page.locator("#delete-names li").all_inner_texts()
    check(len(names) == 5, f"five names: {names}")
    check(any(x.endswith("/") for x in names), f"folders marked: {names}")
    check(text(page, "#delete-more") == "…and 3 more", text(page, "#delete-more"))
    check(page.evaluate("document.activeElement.id") == "delete-cancel", "Cancel keeps the focus")
    page.screenshot(path=str(SHOTS / "w2-delete-names.png"))
    page.keyboard.press("Escape")
    # A hostile-looking name stays text (one item: named in the question).
    open_folder(page, "Weird")
    page.locator("#grid .card .card-main").first.click(modifiers=["Control"])  # select, don't open
    page.click("#fm-delete")
    page.wait_for_selector("#delete-dialog[open]")
    check("<img src=x" in text(page, "#delete-text"), text(page, "#delete-text"))
    check(page.locator("#delete-dialog img").count() == 0, "no markup from a name")
    check(text(page, "#delete-title") == "Delete this file?", text(page, "#delete-title"))
    check(not visible(page, "#delete-names"), "no list for one item")
    page.keyboard.press("Escape")


@scenario
def w2_password_screens_labels_box_and_warnings(page):
    """M5, M6, L1: visible labels, the error in a narrow red box above the
    buttons, the full algorithm name, warnings in amber."""
    page.click("#btn-pick")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(page.locator("label[for=password]").inner_text() == "Password", "visible label")
    check(not visible(page, "#password-confirm-field"), "no confirm field when unlocking")
    page.fill("#password", "wrong one")
    page.click("#btn-password-go")
    wait_until(page, "document.getElementById('password-error').dataset.code === 'wrong-password'")
    err = page.locator("#password-error").bounding_box()
    form = page.locator("#password-form").bounding_box()
    go = page.locator("#btn-password-go").bounding_box()
    check(err["y"] < go["y"], "error above the buttons")
    check(err["width"] <= form["width"] + 1, f"error no wider than the form: {err['width']} > {form['width']}")
    check(css(page, "#password-error", "content", "::before") == '"⚠"', "⚠ in front")
    check(css(page, "#password-error .error-hint", "display") == "block", "advice on its own line")
    page.screenshot(path=str(SHOTS / "w2-unlock-error.png"))
    page.click("#btn-back")
    # Create: labels, the full algorithm name, amber warnings.
    page.evaluate("window.__mock.pickKind = 'empty'; window.__mock.benchmarkMs = 50")
    page.click("#btn-new")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(visible(page, "#password-confirm-field"), "confirm field when creating")
    check(page.locator("label[for=password-confirm]").inner_text() == "Confirm password", "its label")
    fits = page.evaluate("""() => { const s = document.getElementById('algorithm');
        const c = document.createElement('canvas').getContext('2d'); c.font = getComputedStyle(s).font;
        return c.measureText(s.options[s.selectedIndex].text).width + 30 <= s.clientWidth; }""")
    check(fits, "XChaCha20-Poly1305 (recommended) fits in the menu")
    wait_until(page, "document.getElementById('kdf-strength').options.length === 4")
    page.select_option("#kdf-strength", "paranoid")
    check(visible(page, "#kdf-warnings"), "warning shown")
    check(css(page, "#kdf-warnings", "border-left-color") == "rgb(251, 191, 36)", "amber, not blue")
    check(css(page, "#kdf-warnings li", "content", "::before") == '"⚠ "', "⚠ on each warning")
    page.fill("#password", "correct horse battery")
    page.fill("#password-confirm", "correct horse batterY")
    page.click("#btn-password-go")
    check("don't match" in text(page, "#password-error"), "mismatch in the same box")
    page.screenshot(path=str(SHOTS / "w2-create-warning.png"))


@scenario
def w2_one_result_message_with_plurals(page):
    """M7: an undoable move is announced once (in the toast), with proper
    plurals; the conflict dialog shows both sizes (L7)."""
    unlock(page)
    page.click("#view-grid")
    drag_onto(page, card(page, "clip.mp4"), card(page, "Family"))
    page.wait_for_selector("#undo-toast:not(.hidden)")
    check(text(page, "#undo-text") == "Moved 1 file.", text(page, "#undo-text"))
    check(text(page, "#vault-message") == "", "said once")
    check("(s)" not in page.evaluate("document.body.innerText"), "no '(s)' anywhere on screen")
    # Copy notes.txt into Vacation, which has its own notes.txt.
    card(page, "notes.txt").click()
    page.keyboard.press("Control+c")
    open_folder(page, "Vacation")
    page.keyboard.press("Control+v")
    page.wait_for_selector("#conflict-dialog[open]")
    sizes = text(page, "#conflict-sizes")
    check(sizes.startswith("Existing: ") and " · This one: " in sizes, sizes)
    page.click("#conflict-cancel")


@scenario
def w2_small_window_dialogs_show_more_below(page):
    """M10: at 800x600 Settings scrolls inside; a "More below" hint shows
    until the end is reached. Long explanations are folded."""
    page.set_viewport_size({"width": 800, "height": 600})
    unlock(page)
    open_settings(page)
    wait_until(page, "document.getElementById('settings-dialog').classList.contains('more-below')",
               message="more-below on a dialog taller than the window")
    check(css(page, "#settings-dialog .row.end", "content", "::before") == '"▾ More below"', "the words")
    page.evaluate("const d = document.getElementById('settings-dialog'); d.scrollTop = d.scrollHeight")
    wait_until(page, "!document.getElementById('settings-dialog').classList.contains('more-below')",
               message="hint goes at the end")
    check("(slow)" in text(page, "#set-rekey"), "rekey marked as slow")
    check(page.locator("#settings-dialog details.more:not(#diag-box)").count() == 1, "explanation folded")
    page.locator("#settings-dialog details.more:not(#diag-box) summary").click()
    wait_until(page, "document.querySelector('#settings-dialog details.more:not(#diag-box)').open",
               message="folded section opened")
    page.click("#set-rekey")
    page.wait_for_selector("#rekey-dialog[open]")
    check(page.locator("#rekey-dialog details.more summary").inner_text() == "When to rekey", "folded why")
    page.screenshot(path=str(SHOTS / "w2-rekey-800.png"))



# ---- Runner ----------------------------------------------------------------------------

# ---- Android: the phone layout and the platform rules (step "android") --------------


def android_ready(page):
    wait_until(page, "document.documentElement.dataset.platform === 'android'", message="android mode")
    wait_until(page, "document.querySelectorAll('#mobile-vault-list button').length > 0", message="vault list")


def phone_unlock(page, name="Photos"):
    android_ready(page)
    page.locator("#mobile-vault-list button", has_text=name).click()
    page.wait_for_selector("#screen-password:not(.hidden)")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#grid .card, #file-rows tr').length > 0")
    if not visible(page, "#grid"):
        phone_view(page, "grid")


def touch(page, selector, kind, x=None, y=None, pid=1):
    """Sends one touch pointer event (pointerType "touch") to an element."""
    page.evaluate("""([sel, kind, x, y, pid]) => {
        const node = document.querySelector(sel);
        const box = node.getBoundingClientRect();
        node.dispatchEvent(new PointerEvent(kind, {
            bubbles: true, cancelable: true, pointerType: "touch", pointerId: pid, isPrimary: pid === 1,
            clientX: x ?? box.left + box.width / 2, clientY: y ?? box.top + box.height / 2 }));
    }""", [selector, kind, x, y, pid])


def small_targets(page, scope):
    """Visible buttons/inputs inside `scope` smaller than 44x44 CSS px."""
    return page.evaluate("""(scope) => [...document.querySelectorAll(scope)]
        .filter((e) => e.offsetParent && !e.closest('.hidden'))
        .map((e) => [e.id || e.className || e.tagName, e.getBoundingClientRect()])
        .filter(([, r]) => r.width > 0 && (r.width < 43.5 || r.height < 43.5))
        .map(([n, r]) => `${n} ${Math.round(r.width)}x${Math.round(r.height)}`)""", scope)


@phone_scenario
def android_start_screen_lists_vaults_and_creates_by_name(page):
    android_ready(page)
    check(not visible(page, "#btn-pick"), "no folder picker on Android")
    check(page.locator("#mobile-vault-list button").all_inner_texts() == ["Photos"], "vault list")
    # Bad names are refused by Rust (here: the mock's copy of the rule), in plain words.
    for bad, code in (("a/b", "invalid-input"), ("..", "invalid-input"), ("Photos", "already-exists")):
        page.fill("#new-vault-name", bad)
        page.click("#btn-new-vault")
        wait_until(page, "document.getElementById('start-error').textContent.trim() !== ''")
        check(page.evaluate("document.querySelector('#start-error').dataset.code ?? ''") in (code, "")
              and visible(page, "#start-error"), f"{bad!r} refused")
        check(visible(page, "#screen-start"), "still on the start screen")
    page.fill("#new-vault-name", "")
    page.click("#btn-new-vault")
    check("Type a name" in text(page, "#start-error"), "empty name explained")
    # A new vault: the create screen, without Paranoid.
    page.fill("#new-vault-name", "  Trip  ")
    page.click("#btn-new-vault")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(text(page, "#password-title") == "Create a new vault", "create screen")
    check(text(page, "#password-folder") == "Trip", "only the name is shown, never an app path")
    wait_until(page, "document.querySelectorAll('#kdf-strength option').length > 0")
    options = page.eval_on_selector_all("#kdf-strength option", "os => os.map(o => o.value)")
    check("paranoid" not in options and "balanced" in options, f"no Paranoid on a phone: {options}")
    page.fill("#password", PASSWORD)
    page.fill("#password-confirm", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#mobile-vault-list button').length === 2")
    check(page.locator("#mobile-vault-list button").all_inner_texts() == ["Photos", "Trip"], "new vault listed")
    page.screenshot(path=str(SHOTS / "android-start.png"))


def anywhere_scenario(fn):
    """A phone scenario in the sideload build (vaults anywhere)."""
    fn.anywhere = True
    return phone_scenario(fn)


@anywhere_scenario
def android_vaults_anywhere_create_open_and_move(page):
    android_ready(page)
    check(visible(page, "#new-vault-where-row") and visible(page, "#btn-open-vault"), "Where and Open shown")
    check(page.eval_on_selector("#new-vault-where", "s => s.value") == "default", "Documents/Pyxis by default")
    check("doesn't delete it" in text(page, "#new-vault-help"), "survives uninstall")
    page.select_option("#new-vault-where", "app")
    check("deletes it" in text(page, "#new-vault-help"), "inside Pyxis explained")
    page.select_option("#new-vault-where", "default")
    page.fill("#new-vault-name", "Trip")
    page.click("#btn-new-vault")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(page.evaluate("window.__mock.createdPlace") == "default", "place sent to Rust")
    check(text(page, "#password-folder") == "/storage/emulated/0/Documents/Pyxis/Trip", "full path shown")
    page.fill("#password", PASSWORD)
    page.fill("#password-confirm", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    page.click("#btn-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#mobile-vault-list .mobile-vault').length === 2")
    places = page.locator("#mobile-vault-list .vault-place").all_inner_texts()
    check(places == ["Inside Pyxis", "Documents/Pyxis"], f"places: {places}")
    # Move the vault inside Pyxis out to a picked folder.
    page.locator("#mobile-vault-list .mobile-vault-move").first.click()
    wait_until(page, "document.getElementById('start-note').textContent.startsWith('Moved to')")
    check(text(page, "#start-note") == "Moved to Vaults.", text(page, "#start-note"))
    wait_until(page, "!document.querySelector('#mobile-vault-list').textContent.includes('Inside Pyxis')")
    check(page.evaluate("window.__mock.moves") == [["Photos", "/storage/emulated/0/Vaults/Photos"]], "moved by name")
    page.screenshot(path=str(SHOTS / "android-anywhere.png"))
    # Open a listed vault elsewhere by its remembered folder.
    page.locator("#mobile-vault-list .mobile-vault", has_text="Photos").click()
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(text(page, "#password-folder") == "/storage/emulated/0/Vaults/Photos", "opened by folder")


@phone_scenario
def android_save_to_device(page):
    phone_unlock(page)
    # ⋯ on a file: "Save to device…", after the not-encrypted warning.
    card(page, "cover.png").locator(".item-more").click()
    page.wait_for_selector("#context-menu:not(.hidden)")
    page.locator("#context-menu .menu-item", has_text="Save to device").click()
    page.wait_for_selector("#confirm-dialog[open]")
    check("not encrypted" in text(page, "#confirm-text"), text(page, "#confirm-text"))
    page.click("#confirm-cancel")
    check(not mock_calls(page, "save_to_device"), "Cancel in the warning saves nothing")
    # The selection bar's Save… (the ⋯ selected the file): one file.
    check(visible(page, "#fm-save"), "Save… on the selection bar")
    page.click("#fm-save")
    page.wait_for_selector("#confirm-dialog[open]")
    page.click("#confirm-ok")
    wait_message(page, "Saved \u201ccover.png\u201d.")
    args = mock_calls(page, "save_to_device")[-1]["args"]
    check(args == {"items": [{"type": "entry", "id": id_of(page, "cover.png")}]}, f"only the id is sent: {args}")
    # Several files: one warning, one folder.
    card(page, "notes.txt").locator(".card-main").tap()
    check(selected_count(page) == 2, "two selected")
    page.click("#fm-save")
    page.wait_for_selector("#confirm-dialog[open]")
    check("2 files" in text(page, "#confirm-text"), text(page, "#confirm-text"))
    page.click("#confirm-ok")
    wait_message(page, "Saved 2 files to Download.")
    # Backing out of the picker does nothing.
    page.evaluate("window.__mock.saveFolder = null")
    before = page.evaluate("window.__mock.savedToDevice.length")
    page.click("#fm-save")
    page.click("#confirm-ok")
    wait_until(page, "window.__mock.calls.filter(c => c.cmd === 'save_to_device').length === 3")
    check(page.evaluate("window.__mock.savedToDevice.length") == before, "backed out: nothing saved")
    # A folder in the selection too: one warning with the total file count,
    # the vault's folders recreated in the picked one.
    page.evaluate("window.__mock.saveFolder = 'Download'")
    page.locator(".card.folder .card-main").first.tap()
    check(visible(page, "#fm-save"), "Save… offered for a mixed selection")
    folder = page.locator(".card.folder .card-label").first.inner_text().strip()
    expected = page.evaluate("""(f) => window.__mock.entries.filter(e => e.name.startsWith(f + '/')
        && !e.name.endsWith('/.pyxis-folder')).length + 2""", folder)
    page.click("#fm-save")
    page.wait_for_selector("#confirm-dialog[open]")
    check(f"{expected} files" in text(page, "#confirm-text"), text(page, "#confirm-text"))
    page.click("#confirm-ok")
    wait_message(page, f"Saved {expected} files in")
    saved = page.evaluate("window.__mock.savedToDevice")
    check(any(p.startswith(folder + "/") for p in saved), f"folder kept: {saved}")
    args = mock_calls(page, "save_to_device")[-1]["args"]
    check({"type": "folder", "path": folder} in args["items"], f"the folder by its vault name: {args}")
    page.click("#fm-clear")
    # The folder tree's menu offers it for one folder as well.
    card(page, folder).locator(".item-more").click()
    page.wait_for_selector("#context-menu:not(.hidden)")
    entries = page.locator("#context-menu .menu-item").all_inner_texts()
    check(any("Save to device" in e for e in entries), f"folder menu: {entries}")
    page.keyboard.press("Escape")
    page.click("#fm-clear")


@phone_scenario
def android_hides_what_rust_refuses(page):
    phone_unlock(page)
    for sel in ("#wipe-pill", "#fm-export"):
        check(not visible(page, sel), f"{sel} hidden on Android")
    # The phone's Import sheet (the round button): Add files and Add folder
    # (Storage Access Framework, tree.rs), and New folder.
    page.click("#m-fab")
    page.wait_for_selector("#m-import-sheet[open]")
    items = page.locator("#m-import-sheet .m-sheet-item:visible").all_inner_texts()
    check([i.strip() for i in items] == ["Add files…", "Add folder…", "New folder…"], f"Import sheet: {items}")
    page.keyboard.press("Escape")
    page.wait_for_selector("#m-import-sheet", state="hidden")
    # The item menu ("⋯") has no Export.
    card(page, "cover.png").locator(".item-more").click()
    page.wait_for_selector("#context-menu:not(.hidden)")
    entries = page.locator("#context-menu .menu-item").all_inner_texts()
    check(not any("Export" in e for e in entries) and any("Rename" in e for e in entries), f"menu: {entries}")
    page.keyboard.press("Escape")
    page.click("#fm-clear")  # "⋯" selected the item; leave selection mode
    # Even if the page asked, Rust (the mock here) refuses with a plain-language error.
    err = page.evaluate("window.__TAURI__.core.invoke('fm_export', { items: [] }).catch(e => e)")
    check(err["code"] == "not-on-this-device" and "Android" in err["message"], f"export refused: {err}")
    err = page.evaluate("window.__TAURI__.core.invoke('import_dropped', { prefix: '', wipe: false }).catch(e => e)")
    check(err["code"] == "not-on-this-device", f"drop import refused: {err}")
    # Settings: no wipe section (the plain delete instead); "lock when
    # hidden" is explained as always on.
    open_settings(page)
    check(not visible(page, "#set-wipe") and not visible(page, "#set-lock-hidden"), "no wipe / lock-hidden toggles")
    check(visible(page, "#set-delete") and not page.is_checked("#set-delete"), "plain delete offered, off by default")
    check("Not a secure wipe" in text(page, "#settings-dialog"), "honest label")
    check(page.locator("#settings-dialog .android-only").first.is_visible(), "always-locks note")
    page.keyboard.press("Escape")
    # The viewer: no fullscreen button (the app already is).
    card(page, "cover.png").locator(".card-main").click()
    page.wait_for_selector("#viewer:not(.hidden)")
    check(not visible(page, "#v-fullscreen"), "no fullscreen button")
    calls = [c["cmd"] for c in page.evaluate("window.__mock.calls")]
    check("pick_folder" not in calls, "the folder picker was never called")


@phone_scenario
def android_touch_layout_tap_long_press_and_more(page):
    phone_unlock(page)
    wide = page.evaluate("document.documentElement.scrollWidth")
    check(wide <= 390, f"nothing wider than the phone: {wide}")
    xs = page.eval_on_selector_all("#grid .card", "cs => [...new Set(cs.map(c => Math.round(c.getBoundingClientRect().left)))]")
    check(len(xs) == 2, f"two columns of big thumbnails: {xs}")
    # 44px targets: app bar, crumb strip, bottom navigation, cards' ⋯.
    tiny = small_targets(page, ".toolbar button, .navbar button, .navbar select, #m-nav button, #grid .item-more")
    check(not tiny, f"touch targets under 44px: {tiny}")
    # Tap a folder: it opens. Tap an image: the viewer.
    page.locator(".card.folder .card-main", has_text="Vacation").tap()
    wait_until(page, "[...document.querySelectorAll('#breadcrumbs .crumb')].map(c => c.textContent).join('/') === 'Vault/Vacation'")
    card(page, "beach.jpg").locator(".card-main").tap()
    page.wait_for_selector("#viewer:not(.hidden)")
    page.click("#v-close")
    page.wait_for_selector("#viewer", state="hidden")
    # Long press: selects (selection mode), and the click after it is swallowed.
    key = card(page, "beach.jpg").get_attribute("data-key")
    sel = f"#grid [data-key='{key}']"
    touch(page, sel, "pointerdown")
    page.clock.run_for(700)
    touch(page, sel, "pointerup")
    # The click Android sends when that finger lifts (no new pointerdown).
    page.eval_on_selector(sel + " .card-main", "n => n.click()")
    check(not visible(page, "#viewer"), "the long press didn't also open the image")
    check(selected_count(page) == 1, "long press selected it")
    check(page.evaluate("document.body.classList.contains('selecting')"), "selection mode")
    check(visible(page, "#fm-bar"), "the selection bar shows")
    # In selection mode a tap selects instead of opening.
    page.locator(".card.folder .card-main").first.tap()
    check(selected_count(page) == 2 and not visible(page, "#viewer"), "tap adds to the selection")
    tiny = small_targets(page, "#fm-bar button")
    check(not tiny, f"selection bar targets under 44px: {tiny}")
    page.screenshot(path=str(SHOTS / "android-selecting.png"))
    # A press that moves is a scroll: nothing changes.
    touch(page, sel, "pointerdown")
    touch(page, sel, "pointermove", 10, 400)
    page.clock.run_for(700)
    touch(page, sel, "pointerup")
    check(selected_count(page) == 2, "scrolling didn't toggle")
    page.click("#fm-clear")
    check(not page.evaluate("document.body.classList.contains('selecting')"), "selection mode ends")
    # ⋯ opens the item's menu with big entries.
    card(page, "beach.jpg").locator(".item-more").tap()
    page.wait_for_selector("#context-menu:not(.hidden)")
    check(selected_count(page) == 1, "⋯ selected the item")
    tiny = small_targets(page, "#context-menu .menu-item")
    check(not tiny, f"menu entries under 44px: {tiny}")
    page.screenshot(path=str(SHOTS / "android-item-menu.png"))
    page.keyboard.press("Escape")
    # The rubber band never starts from a finger (rubberband.js ignores touch).
    check(page.locator("#band.hidden").count() == 1, "no rubber band")


@phone_scenario
def android_viewer_swipe_and_pinch(page):
    phone_unlock(page)
    open_folder(page, "Vacation", "2024")
    page.locator(".card.file .card-main").first.click()
    page.wait_for_selector("#viewer:not(.hidden)")
    viewer_loaded(page)
    check(text(page, "#viewer-counter") == "1 / 3", "first image")
    touch(page, "#stage", "pointerdown", 300, 400)
    touch(page, "#stage", "pointerup", 120, 410)
    wait_until(page, "document.getElementById('viewer-counter').textContent === '2 / 3'", message="swipe left = next")
    touch(page, "#stage", "pointerdown", 100, 400)
    touch(page, "#stage", "pointerup", 300, 400)
    wait_until(page, "document.getElementById('viewer-counter').textContent === '1 / 3'", message="swipe right = previous")
    viewer_loaded(page)
    before = text(page, "#v-zoom-level")
    touch(page, "#stage", "pointerdown", 150, 400, pid=1)
    touch(page, "#stage", "pointerdown", 250, 400, pid=2)
    touch(page, "#stage", "pointermove", 330, 400, pid=2)
    touch(page, "#stage", "pointerup", 150, 400, pid=1)
    touch(page, "#stage", "pointerup", 330, 400, pid=2)
    after = text(page, "#v-zoom-level")
    check(int(after.rstrip("%")) > int(before.rstrip("%")), f"pinch zoomed in: {before} -> {after}")
    check(text(page, "#viewer-counter") == "1 / 3", "a pinch is not a swipe")
    page.screenshot(path=str(SHOTS / "android-viewer.png"))


@phone_scenario
def android_viewer_gallery_drag_and_no_second_decrypt(page):
    phone_unlock(page)
    open_folder(page, "Vacation", "2024")
    REQUESTS.clear()
    page.locator(".card.file .card-main").first.click()
    page.wait_for_selector("#viewer:not(.hidden)")
    viewer_loaded(page)
    wait_until(page, "document.querySelectorAll('#stage .layer.neighbor').length === 1", message="next picture waits beside")
    # The pictures follow the finger; a short slow drag glides back.
    stage_touch(page, "pointerdown", 300, 400)
    stage_touch(page, "pointermove", 270, 402)
    drag = page.evaluate("document.getElementById('stage').style.getPropertyValue('--drag')")
    check(drag == "-30px", f"follows the finger: {drag}")
    stage_touch(page, "pointerup", 270, 402)
    check(text(page, "#viewer-counter") == "1 / 3", "short drag: same picture")
    check(page.evaluate("document.getElementById('stage').style.getPropertyValue('--drag')") == "0px", "back home")
    # First picture: a drag to the right meets resistance.
    stage_touch(page, "pointerdown", 100, 400)
    stage_touch(page, "pointermove", 200, 400)
    drag = float(page.evaluate("document.getElementById('stage').style.getPropertyValue('--drag')").rstrip("px"))
    check(0 < drag < 100, f"resistance at the first picture: {drag}")
    stage_touch(page, "pointerup", 200, 400)
    check(text(page, "#viewer-counter") == "1 / 3", "nothing before the first")
    # Through the folder and back. Rust sends no-store, so a picture shown
    # again from a NEW <img> would be decrypted again; the gallery keeps the
    # loaded neighbours instead.
    def swipe_to(x1, x2, want):
        stage_touch(page, "pointerdown", x1, 400)
        stage_touch(page, "pointermove", (x1 + x2) / 2, 400)
        stage_touch(page, "pointerup", x2, 400)
        wait_until(page, f"document.getElementById('viewer-counter').textContent === '{want}'", message=f"swipe to {want}")
        viewer_loaded(page)

    fulls = lambda: [i for k, i in REQUESTS if k == "full"]  # noqa: E731
    swipe_to(300, 100, "2 / 3")
    swipe_to(300, 100, "3 / 3")
    check(len(fulls()) == 3 and len(set(fulls())) == 3, f"each picture requested once: {len(fulls())} requests")
    first, second, third = fulls()
    swipe_to(100, 300, "2 / 3")
    check(fulls().count(second) == 1 and fulls().count(third) == 1, "back one: shown from memory")
    swipe_to(100, 300, "1 / 3")
    # The first picture was two away and dropped (memory stays bounded);
    # it was loaded again ahead of time, once.
    check(fulls().count(first) == 2 and len(fulls()) == 4, f"bounded window: {fulls()}")
    check(page.locator("#stage .layer").count() <= 4, "only a few pictures kept")
    check(page.locator("#filmstrip > *").count() == 0, "no filmstrip (and its thumbnails) on a phone")
    # A drag down closes.
    stage_touch(page, "pointerdown", 200, 300)
    stage_touch(page, "pointermove", 205, 420)
    check(float(page.evaluate("getComputedStyle(document.getElementById('viewer')).getPropertyValue('--backdrop')")) < 1, "backdrop fades")
    stage_touch(page, "pointerup", 205, 560)
    page.wait_for_selector("#viewer", state="hidden")
    check(page.locator("#stage .layer").count() == 0, "pictures dropped on close")


def phone_video_scenario(fn):
    if VIDEO_TESTS:
        phone_scenario(fn)
    return fn


@phone_video_scenario
def android_video_tap_shows_bars_and_keeps_playing(page):
    phone_unlock(page)
    open_folder(page, "Family", "Clips")
    page.locator(".card.file .card-main").filter(has_text="sample.webm").first.click()
    page.wait_for_selector("#viewer:not(.hidden)")
    video_ready(page)
    wait_until(page, f"!{PLAYER}.paused", message="video plays")
    idle = "document.getElementById('viewer').classList.contains('idle')"
    page.evaluate("document.getElementById('viewer').classList.add('idle')")

    def tap_video():
        touch(page, "#player", "pointerdown", 200, 400)
        page.clock.run_for(60)
        touch(page, "#player", "pointerup", 200, 400)
        page.evaluate(f"{PLAYER}.dispatchEvent(new PointerEvent('click', {{ bubbles: true, pointerType: 'touch' }}))")
        page.clock.run_for(400)

    tap_video()
    check(not page.evaluate(idle), "tap shows the bars")
    check(not page.evaluate(f"{PLAYER}.paused"), "tap does not pause")
    page.clock.run_for(800)
    check(not page.evaluate(idle), "the bars stay (no flash)")
    page.evaluate(f"{PLAYER}.dispatchEvent(new Event('durationchange'))")
    tap_video()
    check(page.evaluate(idle), "second tap hides them")
    page.evaluate(f"{PLAYER}.dispatchEvent(new Event('durationchange'))")
    check(page.evaluate(idle), "a duration update does not wake the bars")
    tap_video()
    page.click("#vc-play")
    wait_until(page, f"{PLAYER}.paused", message="the control bar pauses")
    # Double tap on the right half: forward 10 s.
    before = player_time(page)
    for _ in range(2):
        touch(page, "#player", "pointerdown", 300, 400)
        page.clock.run_for(40)
        touch(page, "#player", "pointerup", 300, 400)
        page.clock.run_for(80)
    wait_until(page, f"{PLAYER}.currentTime > {before} + 5", message="double tap skipped forward")
    check(page.evaluate(f"{PLAYER}.paused"), "still paused")


@phone_scenario
def android_messages_go_away_on_their_own(page):
    phone_unlock(page)
    page.evaluate("document.getElementById('vault-message').textContent = 'Deleted 10 files.'")
    check(visible(page, "#message-card"), "message shown")
    page.clock.run_for(2000)
    check(visible(page, "#message-card"), "still there after 2 s")
    page.clock.run_for(2500)
    wait_until(page, "document.getElementById('vault-message').textContent === ''", message="message went away")
    check(not visible(page, "#message-card"), "card hidden")
    # A finger on it holds it; a swipe dismisses it.
    page.evaluate("document.getElementById('vault-message').textContent = 'Moved 3 files.'")
    touch(page, "#message-card", "pointerdown", 100, None)
    page.clock.run_for(6000)
    check(visible(page, "#message-card"), "held while touched")
    touch(page, "#message-card", "pointermove", 220, None)
    touch(page, "#message-card", "pointerup", 300, None)
    wait_until(page, "document.getElementById('vault-message').textContent === ''", message="swiped away")
    # The Undo toast can be swiped away too.
    page.evaluate("document.getElementById('undo-toast').classList.remove('hidden')")
    touch(page, "#undo-toast", "pointerdown", 60, None)
    touch(page, "#undo-toast", "pointerup", 300, None)
    check(not visible(page, "#undo-toast"), "undo toast swiped away")


def grow_from_settings_with_progress(page):
    page.evaluate("window.__mock.pages = 8; window.__mock.growMs = 400")
    open_settings(page)
    page.wait_for_selector("#set-grow-container")
    page.click("#set-grow-container")
    page.wait_for_selector("#confirm-dialog[open]")
    page.click("#confirm-ok")
    # Settings closes so the bar is in view; the bar shows real progress.
    wait_until(page, "!document.getElementById('settings-dialog').open", message="settings closed for the grow")
    wait_until(page, "document.getElementById('progress-label').textContent === 'Growing vault… 50%'",
               message="grow percent shown")
    check(visible(page, "#progress-box"), "progress bar visible")
    check(page.evaluate("document.getElementById('btn-cancel').disabled"), "a grow is not cancelled half-way")
    wait_until(page, "document.getElementById('progress-label').textContent === 'Saving the larger vault…'",
               message="saving step shown")
    check(not page.evaluate("document.getElementById('progress').hasAttribute('value')"), "open-ended bar while saving")
    wait_until(page, "document.getElementById('vault-message').textContent === 'Vault grown to 16.0 MiB.'"
               " || document.getElementById('vault-message').textContent.startsWith('Vault grown to 16')",
               message="grown message")
    check(not visible(page, "#progress-box"), "bar gone afterwards")


@scenario
def settings_close_and_grow_progress(page):
    unlock(page)
    open_settings(page)
    page.click("#settings-close")
    wait_until(page, "!document.querySelector('dialog[open]')", message="settings closed")
    page.click("#btn-settings")
    page.wait_for_selector("#settings-dialog[open]")
    page.keyboard.press("Escape")
    wait_until(page, "!document.querySelector('dialog[open]')", message="Esc closes settings")
    grow_from_settings_with_progress(page)


@phone_scenario
def android_settings_close_and_grow_progress(page):
    phone_unlock(page)
    open_settings(page)
    check(page.get_attribute("#m-nav-settings", "aria-current") == "page", "Settings tab lit while open")
    page.click("#settings-close")
    wait_until(page, "!document.querySelector('dialog[open]')", message="settings closed")
    check(page.get_attribute("#m-nav-settings", "aria-current") is None, "Settings tab off after Close")
    page.locator(".card.folder .card-main", has_text="Vacation").tap()
    wait_until(page, "[...document.querySelectorAll('#breadcrumbs .crumb')].map(c => c.textContent).join('/') === 'Vault/Vacation'",
               message="the app still answers after Close")
    grow_from_settings_with_progress(page)


@phone_scenario
def android_locks_when_sent_to_the_background(page):
    phone_unlock(page)
    page.locator(".card.file .card-main").first.click()
    page.evaluate("window.__mock.background()")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(not visible(page, "#viewer"), "viewer closed")
    check("background" in text(page, "#start-note"), f"reason shown: {text(page, '#start-note')}")
    check(page.locator("#grid .card").count() == 0, "no names left on screen")
    wait_until(page, "document.querySelectorAll('#mobile-vault-list button').length > 0", message="vault list back")


@phone_scenario
def android_next_vault_lists_after_a_lock_mid_task(page):
    """A task that never answered before the lock must not block the next vault's listing."""
    phone_unlock(page)
    page.evaluate("window.__mock.hang.add('add_files')")
    phone_import(page)
    page.evaluate("window.__mock.hang.clear(); window.__mock.background()")
    page.wait_for_selector("#screen-start:not(.hidden)")
    phone_unlock(page)
    check(not visible(page, "#empty-note"), "files listed, not stuck on 'Reading the vault…'")
    check(not page.is_disabled("#btn-add"), "Add files works again")


@phone_scenario
def android_file_picker_does_not_lock_and_reports_per_file(page):
    # The picker hides the page; only Rust may lock for that (it doesn't
    # while the picker is open), so the import goes through.
    phone_unlock(page)
    # Hidden while idle: the page leaves the decision to Rust.
    page.evaluate("""Object.defineProperty(document, 'hidden', {configurable: true, get: () => true});
      document.dispatchEvent(new Event('visibilitychange'));""")
    page.wait_for_timeout(300)
    check(visible(page, "#screen-vault"), "page didn't lock on its own")
    page.evaluate("""Object.defineProperty(document, 'hidden', {configurable: true, get: () => false});
      document.dispatchEvent(new Event('visibilitychange'));""")
    page.evaluate("""window.__mock.pickerHides = true;
      window.__mock.pickProblems = [{file: 'Picked file 2', code: 'permission-denied',
        message: "Pyxis couldn't open it.", hint: 'Pick it again.', detail: ''}];""")
    phone_import(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length > 0 && "
               "[...document.querySelectorAll('#grid .card')].some(c => c.textContent.includes('new-photo'))",
               message="imported file shown")
    check(visible(page, "#screen-vault"), "still unlocked")
    wait_until(page, "document.body.textContent.includes('Picked file 2: Pyxis couldn')",
               message="per-file problem shown")
    # Going to the background afterwards still locks.
    page.evaluate("window.__mock.background()")
    page.wait_for_selector("#screen-start:not(.hidden)")


@phone_scenario
def android_add_folder_imports_the_picked_tree(page):
    phone_unlock(page)
    page.evaluate("document.getElementById('btn-add-folder').click()")
    wait_until(page, "document.body.textContent.includes('Camera/Notes: It is a virtual file')",
               message="per-file problem shown")
    check("Added 2 files." in text(page, "#vault-message"), f"result: {text(page, '#vault-message')}")
    names = page.evaluate("window.__mock.entries.map(e => e.name)")
    check("Camera/a.jpg" in names and "Camera/2024/b.mp4" in names, f"structure kept: {names}")
    calls = [c for c in page.evaluate("window.__mock.calls") if c["cmd"] == "add_folder"]
    check(calls and "delete" not in calls[-1]["args"], f"no delete asked with the setting off: {calls}")


@phone_scenario
def android_plain_delete_asks_and_reports_exactly(page):
    phone_unlock(page)
    open_settings(page)
    # Switching it on asks first; Cancel leaves it off.
    page.click("#set-delete")
    page.wait_for_selector("#orig-delete-dialog[open]")
    check("not a secure wipe" in text(page, "#orig-delete-warning"), "warning")
    page.click("#orig-delete-cancel")
    wait_until(page, "!document.getElementById('set-delete').checked", message="still off after Cancel")
    check(not page.evaluate("JSON.parse(sessionStorage.getItem('__mock_settings_file') ?? '{}').deleteAfterImport"), "not saved")
    page.click("#set-delete")
    page.wait_for_selector("#orig-delete-dialog[open]")
    page.click("#orig-delete-ok")
    wait_until(page, "JSON.parse(sessionStorage.getItem('__mock_settings_file') ?? '{}').deleteAfterImport === true",
               message="saved on")
    page.keyboard.press("Escape")
    # Every import asks, with the counts.
    page.evaluate("window.__mock.pickFiles = ['a.jpg', 'b.jpg']; window.__mock.undeletable = ['b.jpg'];")
    phone_import(page)
    page.wait_for_selector("#orig-delete-dialog[open]")
    question = text(page, "#orig-delete-text")
    check("2 files" in question and "plain delete" in question, f"question: {question}")
    check(page.evaluate("document.activeElement.id") == "orig-delete-cancel", "Cancel has the focus")
    page.click("#orig-delete-ok")
    wait_until(page, "document.body.textContent.includes('Deleted 1 original (plain delete, not a secure wipe)')",
               message="report")
    msg = text(page, "#vault-message")
    check("Kept 1 original: b.jpg: The app that holds the original didn't let Pyxis delete it." in msg, msg)
    check(page.evaluate("window.__mock.deletedOriginals") == ["a.jpg"], "only a.jpg deleted")
    # "Import, keep originals" deletes nothing.
    page.evaluate("window.__mock.pickFiles = ['c.jpg']")
    phone_import(page)
    page.wait_for_selector("#orig-delete-dialog[open]")
    page.click("#orig-delete-keep")
    wait_until(page, "document.body.textContent.includes('Added 1 file.')", message="kept")
    check(page.evaluate("window.__mock.deletedOriginals") == ["a.jpg"], "nothing more deleted")


@phone_scenario
def android_shared_files_wait_for_unlock_then_import(page):
    android_ready(page)
    # Cold start / locked: only the count, on the start screen.
    page.evaluate("window.__mock.share(2)")
    wait_until(page, "!document.getElementById('shared-banner').classList.contains('hidden')", message="banner")
    check(text(page, "#shared-banner") == "2 shared files waiting \u2013 unlock a vault to import them.",
          f"banner: {text(page, '#shared-banner')}")
    phone_unlock(page)
    page.wait_for_selector("#shared-dialog[open]")
    check("Import 2 shared files into" in text(page, "#shared-text"), text(page, "#shared-text"))
    options = page.locator("#shared-folder option").all_inner_texts()
    check(options[0] == "Top level", f"folders: {options}")
    page.click("#shared-import")
    wait_until(page, "window.__mock.entries.some(e => e.name === 'shared-2.jpg')", message="imported")
    check(page.evaluate("window.__mock.shared.length") == 0, "the list is used once")
    # Warm start while unlocked: asked at once; Discard drops them.
    page.evaluate("window.__mock.share(1)")
    page.wait_for_selector("#shared-dialog[open]")
    page.click("#shared-discard")
    wait_until(page, "document.body.textContent.includes('The shared files were not imported.')", message="discarded")
    check(page.evaluate("window.__mock.shared.length") == 0, "discarded in Rust")
    # Locking drops anything shared before it.
    page.evaluate("window.__mock.shared.push('content://media/x/9')")
    page.evaluate("window.__mock.background()")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(page.evaluate("window.__mock.shared.length") == 0 and not visible(page, "#shared-banner"), "dropped on lock")
    # No address ever reached the page.
    check("content://" not in page.content(), "no content:// in the page")


@phone_scenario
def android_axe_scan_at_390x844(page):
    if not AXE_JS.exists():
        print("   NOTE: axe-core not installed (npm ci in ui-test/), scan skipped")
        return
    found = {}

    def scan(label):
        for rule, impact, where in axe_violations(page):
            found.setdefault(f"{label}: {rule} ({impact})", where)

    android_ready(page)
    scan("start")
    # The "files waiting" line on the start screen.
    page.evaluate("window.__mock.share(2)")
    wait_until(page, "!document.getElementById('shared-banner').classList.contains('hidden')", message="banner")
    scan("start with shared files")
    page.evaluate("window.__mock.shared = []")
    page.fill("#new-vault-name", "New")
    page.click("#btn-new-vault")
    page.wait_for_selector("#screen-password:not(.hidden)")
    scan("create")
    page.click("#btn-back")
    phone_unlock(page)
    scan("grid")
    card(page, "cover.png").locator(".item-more").click()
    page.wait_for_selector("#context-menu:not(.hidden)")
    scan("item menu")
    page.keyboard.press("Escape")
    page.click("#fm-clear")
    phone_view(page, "list")
    scan("list")
    phone_view(page, "grid")
    open_settings(page)
    scan("settings")
    # The plain-delete question (switching the setting on).
    page.click("#set-delete")
    page.wait_for_selector("#orig-delete-dialog[open]")
    scan("plain delete question")
    page.click("#orig-delete-cancel")
    page.keyboard.press("Escape")
    # The shared-files dialog.
    page.evaluate("window.__mock.share(1)")
    page.wait_for_selector("#shared-dialog[open]")
    scan("shared files dialog")
    page.click("#shared-discard")
    card(page, "cover.png").locator(".card-main").click()
    viewer_loaded(page)
    scan("viewer")
    check(not found, "axe found: " + "; ".join(f"{k} at {v}" for k, v in found.items()))


# ---- Android: quick unlock with biometrics (quickui.js, src/quick/) -------------------
# The mock plays Rust: `__mock.quick.blockedBy` is the rule that asks for the
# password, `__mock.quick.outcome` what the fingerprint prompt answers.

QUICK_ON = """Object.assign(window.__mock.quick, { enabled: true, autoPrompt: false, blockedBy: null, used: 0,
    policy: { passwordEveryMins: 1440, idleMins: 60, maxFailures: 3, quickUnlocks: 10, passwordAfterAppRestart: false } })"""


def quick_calls(page, cmd):
    return [c for c in page.evaluate("window.__mock.calls") if c["cmd"] == cmd]


def open_vault_screen(page, name="Photos"):
    """The password screen of a vault (start screen → vault name)."""
    android_ready(page)
    page.locator("#mobile-vault-list button", has_text=name).click()
    page.wait_for_selector("#screen-password:not(.hidden)")


def wait_quick_box(page):
    wait_until(page, "!document.getElementById('quick-box').classList.contains('hidden')", message="quick-unlock box")


@phone_scenario
def android_quick_unlock_enable_needs_the_password(page):
    phone_unlock(page)
    open_settings(page)
    wait_until(page, "!document.getElementById('quick-settings').classList.contains('hidden')", message="section shown")
    check("Quick unlock" in text(page, "#quick-settings legend"), "section title")
    check("password every time" in text(page, "#quick-status"), f"off status: {text(page, '#quick-status')}")
    check(not visible(page, "#quick-off") and not visible(page, "#quick-lock"), "no disable/lock while off")
    page.click("#quick-on")
    page.wait_for_selector("#quick-dialog[open]")
    # The trade-off is said before anything is switched on.
    tradeoff = text(page, "#quick-tradeoff")
    check("skips the password" in tradeoff and "rooted" in tradeoff, f"trade-off: {tradeoff}")
    check(page.input_value("#quick-preset") == "balanced", "Balanced is the default")
    check(not page.is_checked("#quick-auto"), "automatic prompt is off by default")
    check(page.input_value("#quick-every") == "1440" and page.input_value("#quick-count") == "10", "balanced numbers")
    check("every restart of the phone" in text(page, "#quick-preset-help"), "rules in words")
    # No "never" anywhere: the longest choice is 7 days.
    options = page.eval_on_selector_all("#quick-every option", "o => o.map((x) => x.textContent)")
    check(options == ["1 hour", "12 hours", "24 hours", "3 days", "7 days"], f"choices: {options}")
    # 1. No password: the form doesn't even ask Rust.
    page.click("#quick-save")
    check(not quick_calls(page, "quick_enable"), "no enable call without a password")
    # 2. A wrong password: refused, nothing switched on.
    page.fill("#quick-password", "not-it")
    page.click("#quick-save")
    wait_until(page, "document.getElementById('quick-error').textContent.includes('Wrong password')", message="wrong password shown")
    check(page.input_value("#quick-password") == "", "wrong password emptied")
    check(page.evaluate("window.__mock.quick.enabled") is False, "still off")
    # 3. A cancelled fingerprint: still off, said plainly.
    page.evaluate("window.__mock.quick.outcome = 'cancelled'")
    page.fill("#quick-password", PASSWORD)
    page.click("#quick-save")
    wait_until(page, "document.getElementById('quick-error').textContent.includes('not turned on')", message="cancel said")
    check(page.evaluate("window.__mock.quick.enabled") is False, "still off after cancel")
    # 4. Right password + fingerprint: on, with the chosen rules.
    page.evaluate("window.__mock.quick.outcome = 'match'")
    page.select_option("#quick-preset", "strict")
    check(page.input_value("#quick-every") == "60" and page.is_checked("#quick-restart"), "strict fills the fields")
    page.fill("#quick-password", PASSWORD)
    page.click("#quick-save")
    wait_until(page, "!document.getElementById('quick-dialog').open", message="dialog closed")
    calls = page.evaluate("window.__mock.quick.enableCalls")
    check(all(c["withPassword"] for c in calls) and calls[-1]["preset"] == "strict" and calls[-1]["autoPrompt"] is False, f"enable calls: {calls}")
    check(page.input_value("#quick-password") == "", "password not left in the dialog")
    wait_until(page, "document.getElementById('quick-status').textContent.includes('Quick unlock is on')", message="on status")
    check("Key kept in: TEE" in text(page, "#quick-status"), "hardware level shown")
    check(visible(page, "#quick-off") and visible(page, "#quick-lock") and not visible(page, "#quick-on"), "on buttons")
    # Looser rules need the password again; tighter ones don't.
    page.click("#quick-rules")
    page.wait_for_selector("#quick-dialog[open]")
    check(not visible(page, "#quick-password") and not visible(page, "#quick-tradeoff"), "no password asked up front")
    page.select_option("#quick-preset", "relaxed")
    page.click("#quick-save")
    wait_until(page, "getComputedStyle(document.getElementById('quick-password-field')).display !== 'none'", message="password asked")
    check("looser" in text(page, "#quick-password-help"), "says why")
    check(page.evaluate("window.__mock.quick.policy.passwordEveryMins") == 60, "not loosened without the password")
    page.fill("#quick-password", PASSWORD)
    page.click("#quick-save")
    wait_until(page, "!document.getElementById('quick-dialog').open", message="saved")
    check(page.evaluate("window.__mock.quick.policy.passwordEveryMins") == 10080, "loosened with the password")
    page.click("#quick-rules")
    page.select_option("#quick-idle", "5")
    check(page.input_value("#quick-preset") == "custom", "a changed field means Custom")
    page.click("#quick-save")
    wait_until(page, "!document.getElementById('quick-dialog').open", message="tightened at once")
    check(page.evaluate("window.__mock.quick.policy.idleMins") == 5, "custom tighter rule saved")
    # Turn off: Rust deletes the files and the key.
    page.click("#quick-off")
    wait_until(page, "!document.getElementById('quick-on').classList.contains('hidden')", message="off again")
    check(page.evaluate("window.__mock.quick.enabled") is False and quick_calls(page, "quick_disable"), "disabled")
    page.screenshot(path=str(SHOTS / "android-quick-settings.png"))


@phone_scenario
def android_quick_unlock_button_only_when_allowed(page):
    android_ready(page)
    # Off: no button, no note, and no prompt.
    open_vault_screen(page)
    wait_until(page, "window.__mock.calls.some((c) => c.cmd === 'quick_status')", message="status asked")
    check(not visible(page, "#quick-box") and not visible(page, "#btn-quick"), "nothing while off")
    page.click("#btn-back")
    page.evaluate(QUICK_ON)
    open_vault_screen(page)
    wait_quick_box(page)
    check(visible(page, "#btn-quick") and text(page, "#btn-quick") == "Unlock with fingerprint", "button shown when allowed")
    check(not visible(page, "#quick-note"), "no note when allowed")
    check(page.evaluate("window.__mock.quick.prompts") == 0, "no automatic prompt (default off)")
    page.click("#btn-quick")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    check(page.evaluate("window.__mock.quick.used") == 1, "one quick unlock used")
    page.click("#btn-lock")
    # A rule asks for the password: no button, the reason in words.
    page.evaluate("window.__mock.quick.blockedBy = 'since-password'")
    open_vault_screen(page)
    wait_quick_box(page)
    check(not visible(page, "#btn-quick"), "no button when the rules say password")
    check("more than 24 hours since you last typed it" in text(page, "#quick-note"), f"note: {text(page, '#quick-note')}")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    page.click("#btn-lock")
    open_vault_screen(page)
    wait_quick_box(page)
    check(visible(page, "#btn-quick"), "typing the password allows quick unlock again")
    page.click("#btn-back")
    # Creating a vault never offers it.
    page.fill("#new-vault-name", "Brand new")
    page.click("#btn-new-vault")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(not visible(page, "#quick-box"), "no quick unlock when creating")
    page.click("#btn-back")
    # Automatic prompt: once, when the screen opens; Cancel is silent.
    page.evaluate("Object.assign(window.__mock.quick, { autoPrompt: true, outcome: 'cancelled', prompts: 0 })")
    open_vault_screen(page)
    wait_until(page, "window.__mock.quick.prompts === 1", message="auto prompt")
    wait_quick_box(page)
    page.wait_for_selector("#btn-quick:not(.hidden)")
    check(text(page, "#password-error").strip() == "", "cancel shows no error")
    time.sleep(0.2)
    check(page.evaluate("window.__mock.quick.prompts") == 1, "auto prompt only once")
    page.click("#btn-back")
    page.evaluate("window.__mock.quick.outcome = 'match'")
    # (No wait for the password screen: the prompt may finish first.)
    android_ready(page)
    page.locator("#mobile-vault-list button", has_text="Photos").click()
    page.wait_for_selector("#screen-vault:not(.hidden)")
    check(page.evaluate("window.__mock.quick.prompts") == 2, "auto prompt unlocked")


@phone_scenario
def android_quick_unlock_failure_and_expiry_messages(page):
    page.evaluate(QUICK_ON)
    open_vault_screen(page)
    wait_quick_box(page)

    def tap_and_expect(outcome, error_part, note_part):
        page.evaluate(f"window.__mock.quick.outcome = {json.dumps(outcome)}")
        page.click("#btn-quick")
        wait_until(page, f"document.getElementById('password-error').textContent.includes({json.dumps(error_part)})", message=f"{outcome}: error")
        wait_until(page, f"document.getElementById('quick-note').textContent.includes({json.dumps(note_part)})", message=f"{outcome}: note")
        check(not visible(page, "#btn-quick"), f"{outcome}: no button after")
        check(page.evaluate("document.activeElement.id") == "password", f"{outcome}: password field focused")

    tap_and_expect("failed", "didn't match", "didn't match 3 times in a row")
    page.evaluate("window.__mock.quick.blockedBy = null")
    page.click("#btn-back")
    open_vault_screen(page)
    wait_quick_box(page)
    tap_and_expect("lockout", "paused fingerprint unlock", "Android paused fingerprint unlock")
    page.evaluate("window.__mock.quick.blockedBy = null")
    page.click("#btn-back")
    open_vault_screen(page)
    wait_quick_box(page)
    tap_and_expect("invalidated", "fingerprints or screen lock changed", "Turn it on again in Settings")
    check(page.evaluate("window.__mock.quick.enabled") is False, "invalidated: switched off")
    # The count limit and the manual lock.
    page.evaluate(QUICK_ON + "; window.__mock.quick.turnedOff = null; window.__mock.quick.outcome = 'match'; window.__mock.quick.used = 10")
    page.click("#btn-back")
    open_vault_screen(page)
    wait_quick_box(page)
    check("used 10 times" in text(page, "#quick-note") and not visible(page, "#btn-quick"), "count limit")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    if not visible(page, "#grid"):
        phone_view(page, "grid")
    open_settings(page)
    wait_until(page, "!document.getElementById('quick-lock').classList.contains('hidden')", message="lock button")
    page.click("#quick-lock")
    page.wait_for_selector("#screen-start:not(.hidden)")
    check("password is needed" in text(page, "#start-note"), "start screen says why")
    open_vault_screen(page)
    wait_quick_box(page)
    check("Require password now" in text(page, "#quick-note"), "manual lock note")
    page.screenshot(path=str(SHOTS / "android-quick-note.png"))


@phone_scenario
def android_quick_unlock_axe_at_390x844(page):
    if not AXE_JS.exists():
        print("   NOTE: axe-core not installed (npm ci in ui-test/), scan skipped")
        return
    found = {}

    def scan(label):
        for rule, impact, where in axe_violations(page):
            found.setdefault(f"{label}: {rule} ({impact})", where)

    page.evaluate(QUICK_ON)
    open_vault_screen(page)
    wait_quick_box(page)
    scan("unlock with button")
    page.screenshot(path=str(SHOTS / "android-quick-button.png"))
    check(small_targets(page, "#btn-quick") == [], "fingerprint button is a 44px target")
    page.evaluate("window.__mock.quick.blockedBy = 'idle'")
    page.click("#btn-back")
    open_vault_screen(page)
    wait_quick_box(page)
    scan("unlock with reason")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    open_settings(page)
    wait_until(page, "!document.getElementById('quick-lock').classList.contains('hidden')", message="on")
    scan("settings (quick unlock on)")
    page.click("#quick-off")
    wait_until(page, "!document.getElementById('quick-on').classList.contains('hidden')", message="off")
    page.click("#quick-on")
    page.wait_for_selector("#quick-dialog[open]")
    scan("enable dialog")
    page.click("#quick-save")  # empty password: the browser's own hint
    page.fill("#quick-password", "nope")
    page.click("#quick-save")
    wait_until(page, "document.getElementById('quick-error').textContent.length > 0", message="error")
    scan("enable dialog with error")
    page.screenshot(path=str(SHOTS / "android-quick-enable.png"))
    check(not found, "axe found: " + "; ".join(f"{k} at {v}" for k, v in found.items()))


@scenario
def desktop_has_no_quick_unlock(page):
    """Quick unlock is Android only: a computer never shows or asks for it."""
    wait_until(page, "document.documentElement.dataset.platform === 'desktop'", message="platform loaded")
    page.click("#btn-pick")
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(not visible(page, "#quick-box") and not visible(page, "#btn-quick"), "no fingerprint button")
    page.click("#btn-back")
    unlock(page)
    open_settings(page)
    check(not visible(page, "#quick-settings"), "no quick-unlock section")
    page.keyboard.press("Escape")
    check(not any(c["cmd"].startswith("quick_") for c in page.evaluate("window.__mock.calls")), "no quick_* calls")


@scenario
def desktop_has_no_android_bits(page):
    """On a computer the page must look and act exactly as before."""
    wait_until(page, "document.documentElement.dataset.platform === 'desktop'", message="platform loaded")
    check(visible(page, "#btn-pick") and not visible(page, "#mobile-vaults"), "folder picker, no vault list")
    unlock(page)
    page.click("#view-grid")
    check(page.locator(".item-more").count() == 0, "no ⋯ buttons on a computer")
    check(page.locator("#grid .card").first.get_attribute("draggable") == "true", "drag and drop as before")
    check(visible(page, "#fm-export") is False and page.locator("#fm-export.desktop-only").count() == 1, "export in the bar (shown when selected)")
    card(page, "cover.png").locator(".card-main").click(modifiers=["Control"])
    check(visible(page, "#fm-export"), "Export… shows on a computer")
    check(not page.evaluate("document.body.classList.contains('selecting')"), "no phone selection mode")
    # No plain delete, no share sheet: the page never asks for them, and a
    # settings save sends exactly the keys it always sent.
    check(not visible(page, "#set-delete") and not visible(page, "#shared-banner"), "no Android-only import bits")
    open_settings(page)
    page.click("#set-playback")
    page.keyboard.press("Escape")
    calls = page.evaluate("window.__mock.calls")
    saves = [c for c in calls if c["cmd"] == "save_settings"]
    check(saves and "deleteAfterImport" not in saves[-1]["args"]["settings"], f"settings sent: {saves}")
    check(not any(c["cmd"] in ("shared_waiting", "import_shared") for c in calls), "no share-sheet calls")


# ---- The phone UI (mobile.js, mobile.css, docs/MOBILE-UI.md) ----------------------------
# Run at four sizes: a 390x844 phone, a small 360x740 phone, a phone held
# sideways (844x390) and an 800x1280 tablet. Gestures are dispatched as touch
# pointer events; the on-screen keyboard is simulated through visualViewport.

PHONE_SIZES = {"390x844": (390, 844), "360x740": (360, 740), "844x390": (844, 390), "800x1280": (800, 1280)}


def phone_sizes(fn):
    """Registers `fn(page, w, h)` once per PHONE_SIZES entry (name_WxH)."""
    for tag, (w, h) in PHONE_SIZES.items():
        def run(page, fn=fn, w=w, h=h):
            return fn(page, w, h)
        run.__name__ = f"{fn.__name__}_{tag}"
        run.phone = True
        run.viewport = {"width": w, "height": h}
        RESULTS.append(run)
    return fn


# Every control a finger can use. Checkboxes and radios count with their
# label (the label is the target); inline text links inside running text are
# left out (they are words in a sentence; they get padding instead).
TARGETS_JS = """(scopeSel) => {
    const scope = scopeSel ? document.querySelector(scopeSel) : document;
    const SEL = 'button, a[href], input:not([type="hidden"]), select, textarea, summary, [role="button"], '
      + '[role="tab"], [role="menuitem"], [role="treeitem"], [tabindex]:not([tabindex="-1"])';
    const out = [];
    for (const e of scope.querySelectorAll(SEL)) {
        if (e.classList.contains('skip-link')) continue;
        if (e.matches('button.link, a') && e.closest('p')) continue;
        if (e.closest('.hidden, [hidden], dialog:not([open])')) continue;
        const target = e.matches('input[type="checkbox"], input[type="radio"]') && e.closest('label') ? e.closest('label') : e;
        const r = target.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (getComputedStyle(target).visibility === 'hidden') continue;
        if (r.bottom <= 0 || r.top >= innerHeight || r.right <= 0 || r.left >= innerWidth) continue;
        if (r.width < 43.5 || r.height < 43.5) {
            out.push(`${e.id || e.getAttribute('aria-label') || e.className || e.tagName} ${Math.round(r.width)}x${Math.round(r.height)}`);
        }
    }
    return out;
}"""


def tiny_targets(page, scope=None):
    """Visible controls under 44x44 CSS px (in `scope`, or the whole page)."""
    return page.evaluate(TARGETS_JS, scope)


def no_sideways_scroll(page, w, label):
    wide = page.evaluate("document.documentElement.scrollWidth")
    check(wide <= w, f"{label}: page wider than the screen ({wide} > {w})")


def back(page):
    """The Android Back button: Tauri moves the WebView back in its history."""
    page.evaluate("history.back()")
    page.wait_for_timeout(150)


def long_press(page, locator):
    locator.scroll_into_view_if_needed()
    box = locator.bounding_box()
    x, y = box["x"] + box["width"] / 2, box["y"] + min(40, box["height"] / 2)
    page.evaluate("""([x, y, kind]) => {
        const node = document.elementFromPoint(x, y);
        node.dispatchEvent(new PointerEvent(kind, { bubbles: true, cancelable: true, pointerType: "touch",
            pointerId: 5, isPrimary: true, clientX: x, clientY: y }));
    }""", [x, y, "pointerdown"])
    page.clock.run_for(700)
    page.evaluate("""([x, y]) => {
        const node = document.elementFromPoint(x, y);
        node.dispatchEvent(new PointerEvent("pointerup", { bubbles: true, cancelable: true, pointerType: "touch",
            pointerId: 5, isPrimary: true, clientX: x, clientY: y }));
    }""", [x, y])


def stage_touch(page, kind, x, y, pid=1):
    touch(page, "#stage", kind, x, y, pid=pid)


def tap_stage(page, x, y):
    stage_touch(page, "pointerdown", x, y)
    page.clock.run_for(60)
    stage_touch(page, "pointerup", x, y)


@phone_sizes
def phone_layout_targets_and_axe(page, w, h):
    """Every main screen: no sideways scrolling, every control ≥ 44 px, axe clean."""
    found = {}
    use_axe = AXE_JS.exists()

    def look(label, scope=None):
        no_sideways_scroll(page, w, label)
        tiny = tiny_targets(page, scope)
        check(not tiny, f"{label}: touch targets under 44px: {tiny}")
        if use_axe:
            for rule, impact, where in axe_violations(page):
                found.setdefault(f"{label}: {rule} ({impact})", where)

    android_ready(page)
    look("start")
    page.locator("#mobile-vault-list button", has_text="Photos").click()
    page.wait_for_selector("#screen-password:not(.hidden)")
    look("unlock")
    page.click("#btn-back")
    page.fill("#new-vault-name", "New")
    page.click("#btn-new-vault")
    page.wait_for_selector("#screen-password:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#kdf-strength option').length > 0")
    look("create")
    page.click("#btn-back")
    phone_unlock(page)
    # The app bar: the vault's name; the bottom navigation is on screen.
    check(text(page, "#vault-folder") == "Photos" and visible(page, "#vault-folder"), "vault name in the app bar")
    nav = page.locator("#m-nav").bounding_box()
    check(abs(nav["y"] + nav["height"] - h) < 1.5, f"bottom navigation at the bottom: {nav}")
    check(not visible(page, "#tree-panel") and not visible(page, "#btn-add"), "no side panel, no desktop toolbar")
    cols = page.eval_on_selector_all("#grid .card", "cs => new Set(cs.map(c => Math.round(c.getBoundingClientRect().left))).size")
    check(cols >= 2, f"at least two columns: {cols}")
    look("files")
    phone_view(page, "list")
    look("list")
    phone_view(page, "grid")
    for opener, sheet in (("#m-fab", "#m-import-sheet"), ("#m-view", "#m-view-sheet"),
                          ("#m-folders", "#m-browse-sheet"), ("#m-nav-tags", "#m-browse-sheet")):
        page.click(opener)
        page.wait_for_selector(f"{sheet}[open]")
        page.wait_for_timeout(250)  # the slide-up
        box = page.locator(sheet).bounding_box()
        check(abs(box["y"] + box["height"] - h) < 1.5, f"{sheet} sits on the bottom edge: {box}")
        look(f"sheet {opener}", sheet)
        page.keyboard.press("Escape")
        page.wait_for_selector(sheet, state="hidden")
    open_settings(page)
    page.wait_for_timeout(250)
    look("settings", "#settings-dialog")
    page.keyboard.press("Escape")
    # Selection mode and the item menu.
    long_press(page, card(page, "cover.png"))
    check(visible(page, "#fm-bar") and not visible(page, "#m-nav"), "selection bar replaces the navigation")
    look("selection")
    page.click("#fm-clear")
    card(page, "cover.png").locator(".item-more").click()
    page.wait_for_selector("#context-menu:not(.hidden)")
    page.wait_for_timeout(250)
    menu = page.locator("#context-menu").bounding_box()
    check(abs(menu["y"] + menu["height"] - h) < 1.5 and menu["width"] >= w - 1, f"item menu is a bottom sheet: {menu}")
    look("item menu", "#context-menu")
    page.locator("#context-menu .menu-item", has_text="Delete").click()
    page.wait_for_selector("#delete-dialog[open]")
    page.wait_for_timeout(250)
    look("delete", "#delete-dialog")
    page.click("#delete-cancel")
    page.click("#fm-clear")
    card(page, "cover.png").locator(".card-main").click()
    viewer_loaded(page)
    look("viewer", "#viewer")
    page.click("#v-close")
    if VIDEO_TESTS:
        card(page, "clip.mp4").locator(".card-main").click()
        page.wait_for_selector("#vc:not(.hidden)")
        look("video", "#viewer")
        page.click("#v-close")
    page.screenshot(path=str(SHOTS / f"phone-files-{w}x{h}.png"))
    check(not found, "axe found: " + "; ".join(f"{k} at {v}" for k, v in found.items()))


@phone_sizes
def phone_back_button_steps_back_and_locks_at_the_top(page, w, h):
    android_ready(page)
    check(page.evaluate("history.state") is None, "start screen: no extra history entry (Back leaves)")
    page.locator("#mobile-vault-list button", has_text="Photos").click()
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(page.evaluate("history.state && history.state.pyxisBack") is True, "password screen: Back is ours")
    back(page)
    page.wait_for_selector("#screen-start:not(.hidden)")
    phone_unlock(page)
    open_folder(page, "Vacation", "2024")
    wait_until(page, "[...document.querySelectorAll('#breadcrumbs .crumb')].map(c => c.textContent).join('/') === 'Vault/Vacation/2024'")
    # Viewer -> closes.
    page.locator(".card.file .card-main").first.click()
    page.wait_for_selector("#viewer:not(.hidden)")
    back(page)
    page.wait_for_selector("#viewer", state="hidden")
    # Selection -> cleared.
    long_press(page, page.locator(".card.file").first)
    check(selected_count(page) == 1, "selected")
    back(page)
    wait_until(page, "document.querySelectorAll('#grid [aria-selected=true]').length === 0", message="selection cleared")
    # A sheet -> closes (without doing anything).
    page.click("#m-fab")
    page.wait_for_selector("#m-import-sheet[open]")
    back(page)
    page.wait_for_selector("#m-import-sheet", state="hidden")
    calls = [c["cmd"] for c in page.evaluate("window.__mock.calls")]
    check("pick_files" not in calls, "closing the sheet imported nothing")
    # A question -> answered "Cancel".
    before = page.evaluate("window.__mock.entries.length")
    page.locator(".card.file .item-more").first.click()
    page.wait_for_selector("#context-menu:not(.hidden)")
    back(page)
    page.wait_for_selector("#context-menu", state="hidden")
    page.locator(".card.file .item-more").first.click()
    page.locator("#context-menu .menu-item", has_text="Delete").click()
    page.wait_for_selector("#delete-dialog[open]")
    back(page)
    page.wait_for_selector("#delete-dialog", state="hidden")
    page.wait_for_timeout(200)
    check(page.evaluate("window.__mock.entries.length") == before, "Back on Delete deletes nothing")
    page.click("#fm-clear")
    # A search -> cleared, then the search row closes.
    page.click("#m-search")
    page.fill("#search", "beach")
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 1")
    back(page)
    check(page.input_value("#search") == "", "search cleared")
    check(not visible(page, "#search"), "search row closed")
    # Folders -> up, one level per Back.
    back(page)
    wait_until(page, "[...document.querySelectorAll('#breadcrumbs .crumb')].map(c => c.textContent).join('/') === 'Vault/Vacation'", message="up one")
    back(page)
    wait_until(page, "[...document.querySelectorAll('#breadcrumbs .crumb')].map(c => c.textContent).join('/') === 'Vault'", message="top")
    # At the top: Back LOCKS (never leaves an open vault behind).
    back(page)
    page.wait_for_selector("#screen-start:not(.hidden)")
    check(page.locator("#grid .card").count() == 0, "no names left on screen")
    check("lock" in [c["cmd"] for c in page.evaluate("window.__mock.calls")], "Rust was told to lock")
    wait_until(page, "history.state === null || !history.state.pyxisBack", message="start screen: Back leaves again")


@phone_sizes
def phone_viewer_gestures(page, w, h):
    phone_unlock(page)
    open_folder(page, "Vacation", "2024")
    page.locator(".card.file .card-main").first.click()
    viewer_loaded(page)
    cx, cy = w / 2, h / 2
    # One tap hides the bars; another shows them.
    page.evaluate("document.getElementById('viewer').classList.remove('idle')")
    tap_stage(page, cx, cy)
    page.clock.run_for(400)
    check(page.evaluate("document.getElementById('viewer').classList.contains('idle')"), "tap hid the bars")
    tap_stage(page, cx, cy)
    page.clock.run_for(400)
    check(not page.evaluate("document.getElementById('viewer').classList.contains('idle')"), "tap showed them")
    # Double tap: zoom in there; again: back to fit.
    fit = page.evaluate("getComputedStyle(document.querySelector('.layer.shown')).transform")
    tap_stage(page, cx, cy)
    page.clock.run_for(120)
    tap_stage(page, cx, cy)
    page.clock.run_for(400)
    zoomed = page.evaluate("getComputedStyle(document.querySelector('.layer.shown')).transform")
    check(zoomed != fit, f"double tap zoomed: {fit} -> {zoomed}")
    check(page.evaluate("document.getElementById('stage').classList.contains('can-pan')"), "zoomed in: drag pans")
    # Zoomed in, a swipe down pans: the viewer stays.
    stage_touch(page, "pointerdown", cx, cy - 100)
    stage_touch(page, "pointerup", cx, cy + 100)
    check(visible(page, "#viewer"), "no close while zoomed in")
    tap_stage(page, cx, cy)
    page.clock.run_for(120)
    tap_stage(page, cx, cy)
    page.clock.run_for(400)
    check(not page.evaluate("document.getElementById('stage').classList.contains('can-pan')"), "double tap: back to fit")
    # Swipe sideways: next; swipe down: close.
    stage_touch(page, "pointerdown", cx + 100, cy)
    stage_touch(page, "pointerup", cx - 100, cy + 5)
    wait_until(page, "document.getElementById('viewer-counter').textContent === '2 / 3'", message="swipe = next")
    stage_touch(page, "pointerdown", cx, cy - 120)
    stage_touch(page, "pointerup", cx + 10, cy + 60)
    page.wait_for_selector("#viewer", state="hidden")


@phone_sizes
def phone_keyboard_password_and_font_size(page, w, h):
    android_ready(page)
    page.locator("#mobile-vault-list button", has_text="Photos").click()
    page.wait_for_selector("#screen-password:not(.hidden)")
    # Show password: on and off; hidden again on Back and on submit.
    page.fill("#password", "secret words")
    page.click("#pw-show")
    check(page.get_attribute("#password", "type") == "text" and text(page, "#pw-show-label") == "Hide password", "shown")
    check(page.get_attribute("#password", "autocomplete") == "off", "no autofill of a vault password")
    page.click("#pw-show")
    check(page.get_attribute("#password", "type") == "password", "hidden")
    page.click("#pw-show")
    page.click("#btn-back")
    page.locator("#mobile-vault-list button", has_text="Photos").click()
    page.wait_for_selector("#screen-password:not(.hidden)")
    check(page.get_attribute("#password", "type") == "password", "hidden again after Back")
    # The on-screen keyboard covers the lower part: the field stays in view.
    kb = int(h * 0.42)
    page.focus("#password")
    page.evaluate("""(kb) => {
        Object.defineProperty(visualViewport, 'height', { configurable: true, get: () => innerHeight - kb });
        visualViewport.dispatchEvent(new Event('resize'));
    }""", kb)
    page.wait_for_timeout(100)
    check(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--kb').trim()") == f"{kb}px", "--kb set")
    box = page.locator("#password").bounding_box()
    check(box["y"] >= 0 and box["y"] + box["height"] <= h - kb + 1, f"password field above the keyboard: {box}, keyboard {kb}")
    page.evaluate("""() => {
        Object.defineProperty(visualViewport, 'height', { configurable: true, get: () => innerHeight });
        visualViewport.dispatchEvent(new Event('resize'));
    }""")
    page.fill("#password", PASSWORD)
    page.click("#btn-password-go")
    page.wait_for_selector("#screen-vault:not(.hidden)")
    wait_until(page, "document.querySelectorAll('#grid .card').length > 0")
    # 200% text size: nothing sideways, the bars still fit, the sheets open.
    page.evaluate("document.documentElement.style.fontSize = '200%'")
    page.wait_for_timeout(200)
    no_sideways_scroll(page, w, "200%")
    for tab in page.locator("#m-nav .m-tab").all():
        box = tab.bounding_box()
        check(box["x"] >= -1 and box["x"] + box["width"] <= w + 1, f"tab on screen at 200%: {box}")
    check(visible(page, "#btn-lock") and visible(page, "#m-search"), "app bar buttons at 200%")
    page.click("#m-fab")
    page.wait_for_selector("#m-import-sheet[open]")
    page.wait_for_timeout(300)  # the slide-up
    box = page.locator("#m-import-sheet").bounding_box()
    check(box["x"] >= -1 and box["x"] + box["width"] <= w + 1 and box["y"] >= 0 and box["y"] + box["height"] <= h + 1,
          f"sheet on screen at 200%: {box}")
    # Taller than the screen: it scrolls, so every entry can be reached.
    last = page.locator("#m-import-sheet .m-sheet-item:visible").last
    last.scroll_into_view_if_needed()
    lb = last.bounding_box()
    check(lb["y"] >= 0 and lb["y"] + lb["height"] <= h + 1, f"last entry reachable at 200%: {lb}")
    page.screenshot(path=str(SHOTS / f"phone-200pct-{w}x{h}.png"))
    page.keyboard.press("Escape")


@phone_scenario
def phone_reduced_motion_and_tree_rows(page):
    phone_unlock(page)
    page.click("#m-fab")
    page.wait_for_selector("#m-import-sheet[open]")
    check(page.evaluate("getComputedStyle(document.getElementById('m-import-sheet')).animationName") == "m-sheet-up", "sheet slides up")
    page.keyboard.press("Escape")
    page.emulate_media(reduced_motion="reduce")
    page.click("#m-fab")
    page.wait_for_selector("#m-import-sheet[open]")
    check(page.evaluate("getComputedStyle(document.getElementById('m-import-sheet')).animationName") == "none", "no slide with reduced motion")
    page.keyboard.press("Escape")
    # The folder tree in its sheet: 44px rows that never overlap (the
    # virtual list counts with the same height, treepanel.js rowHeight).
    page.click("#m-folders")
    page.wait_for_selector("#m-browse-sheet[open]")
    page.click("#tab-folders")
    tops = page.eval_on_selector_all("#tree-rows .tree-row", "rs => rs.map(r => [r.getBoundingClientRect().top, r.getBoundingClientRect().height])")
    check(len(tops) >= 3, f"rows drawn: {tops}")
    for (t1, h1), (t2, _) in zip(tops, tops[1:]):
        check(abs(h1 - 44) < 0.5 and abs(t2 - t1 - 44) < 0.5, f"44px rows, no overlap: {tops}")
    # Choosing a folder opens it and closes the sheet.
    page.locator("#tree-rows .tree-row", has_text="Vacation").click()
    page.wait_for_selector("#m-browse-sheet", state="hidden")
    wait_until(page, "[...document.querySelectorAll('#breadcrumbs .crumb')].map(c => c.textContent).join('/') === 'Vault/Vacation'", message="opened")
    # Tags: the Tags tab; tapping a tag filters, the count shows on the tab.
    page.click("#m-nav-tags")
    page.wait_for_selector("#m-browse-sheet[open]")
    check(page.get_attribute("#m-nav-tags", "aria-current") == "page", "Tags tab lit")
    page.keyboard.press("Escape")
    check(page.get_attribute("#m-nav-files", "aria-current") == "page", "Files tab lit again")


@phone_scenario
def phone_selection_bar_select_all_and_5000_items(page):
    # 5,000 files in one folder (the mock answers like Rust would).
    page.evaluate("""() => {
        for (let i = 0; i < 5000; i++) {
            window.__mock.entries.push({ id: (0xb000000 + i).toString(16).padStart(32, '0'),
                name: `Big/photo-${String(i).padStart(4, '0')}.jpg`, size: 1000 + i, kind: 'image' });
        }
    }""")
    phone_unlock(page)
    open_folder(page, "Big")
    wait_until(page, "document.querySelectorAll('#grid .card').length === 5000", timeout=20, message="5,000 cards")
    # Off-screen cards are skipped by layout (content-visibility).
    check(page.evaluate("getComputedStyle(document.querySelector('#grid .card')).contentVisibility") == "auto", "content-visibility")
    t = page.evaluate("""() => { const a = performance.now(); const area = document.getElementById('file-area');
        for (let i = 0; i < 20; i++) { area.scrollTop += 2000; area.getBoundingClientRect(); document.querySelector('#grid .card:last-child').getBoundingClientRect(); }
        return performance.now() - a; }""")
    check(t < 3000, f"scrolling 5,000 cards stays quick: {t:.0f} ms")
    lazy = page.eval_on_selector_all("#grid .card img", "is => is.filter(i => i.loading === 'lazy').length / Math.max(1, is.length)")
    check(lazy == 1, f"every thumbnail loads lazily: {lazy}")
    page.evaluate("document.getElementById('file-area').scrollTop = 0")
    long_press(page, page.locator("#grid .card").first)
    check(selected_count(page) == 1, "long press selected")
    check(visible(page, "#m-select-all"), "Select all offered")
    page.click("#m-select-all")
    check(text(page, "#fm-count") == "5000 selected", f"all selected: {text(page, '#fm-count')}")
    bar = page.locator("#fm-bar").bounding_box()
    check(abs(bar["y"] + bar["height"] - PHONE["height"]) < 1.5, f"selection bar at the bottom: {bar}")
    check(not visible(page, "#fm-export"), "no Export on a phone")
    page.screenshot(path=str(SHOTS / "phone-select-all.png"))
    page.click("#fm-clear")
    check(visible(page, "#m-nav") and not visible(page, "#fm-bar"), "navigation back")


@scenario
def desktop_page_unchanged_by_the_phone_ui(page):
    """mobile.css and mobile.js do nothing on a computer."""
    wait_until(page, "document.documentElement.dataset.platform === 'desktop'", message="platform loaded")
    unlock(page)
    for sel in ("#m-nav", "#m-search", "#m-view", "#m-folders", "#m-select-all", "#pw-show", "#m-viewer-actions"):
        check(not visible(page, sel), f"{sel} hidden on a computer")
    check(page.evaluate("document.getElementById('sort-key').closest('.navbar') !== null"), "sort stays in the navbar")
    check(page.evaluate("document.getElementById('tree-panel').parentElement.id") == "vault-body", "side panel in place")
    check(page.evaluate("document.getElementById('v-play').closest('.bar-main') !== null"), "viewer buttons in place")
    check(page.evaluate("history.state") is None, "no history entries added")
    check(page.evaluate("getComputedStyle(document.querySelector('.tree-row')).height") == "26px", "26px tree rows")
    check(visible(page, "#btn-add") and visible(page, "#btn-settings"), "desktop toolbar")


@scenario
def diagnostics_log_is_off_by_default_and_clears_when_switched_off(page):
    """The diagnostics log records nothing until switched on in Settings.

    Off: no stored log and no Diagnostics box. On: recording at once, no
    restart. Off again: the stored log is deleted and the box hidden.
    """
    unlock(page)
    stored = "() => Object.keys(localStorage).filter(k => k.startsWith('pyxis-diag'))"
    open_settings(page)
    check(not page.is_checked("#set-diag"), "off by default")
    check(not visible(page, "#diag-box"), "no Diagnostics box when off")
    page.click("#settings-close")
    page.click("#btn-settings")
    page.keyboard.press("Escape")
    check(page.evaluate(stored) == [], f"nothing stored while off: {page.evaluate(stored)}")
    open_settings(page)
    page.check("#set-diag")
    check(visible(page, "#diag-box"), "the box shows when on")
    page.click("#settings-close")
    open_settings(page)
    page.click("#diag-box summary")
    wait_until(page, "document.getElementById('diag-log').value.length > 0", message="log shown")
    log = page.evaluate("document.getElementById('diag-log').value")
    check("start " in log and "open #settings-dialog" in log, f"records at once: {log!r}")
    check("pyxis-diag" in page.evaluate(stored), "kept on this device")
    page.uncheck("#set-diag")
    check(not visible(page, "#diag-box"), "the box hides when off")
    check(page.evaluate(stored) == [], f"switching off deletes the log: {page.evaluate(stored)}")
    page.click("#settings-close")
    check(page.evaluate(stored) == [], "and records nothing after")


@phone_scenario
def android_settings_close_stays_snappy_in_a_large_vault(page):
    """Closing Settings must not freeze the page when the file grid is large.

    A modal dialog going away used to force a layout of every card (content-visibility
    + un-inert). Opening a folded Settings section must also not start a
    ResizeObserver loop (the 'More below' hint must not change the dialog's size).
    """
    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 2000", timeout=30,
               message="large grid ready")
    open_settings(page)
    page.click("#diag-box summary")
    wait_until(page, "document.getElementById('diag-box').open", message="diagnostics opened")
    start = time.time()
    page.click("#settings-close")
    wait_until(page, "!document.querySelector('#settings-dialog[open]')", timeout=15,
               message="settings closed")
    ms = (time.time() - start) * 1000
    check(ms < 2000, f"Settings close took {ms:.0f}ms with a large grid")
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 2000 && document.getElementById('grid').getClientRects().length > 0",
               message="the files are back")


android_settings_close_stays_snappy_in_a_large_vault.diag_on = True
android_settings_close_stays_snappy_in_a_large_vault.bulk_files = 2000


@phone_scenario
def android_settings_back_and_escape_stay_snappy_in_a_large_vault(page):
    """Android Back and Escape must close Settings as cheaply as the Close button.

    The Close button (form method=dialog) was already instant. Back dispatched
    cancel and called dialog.close() from popstate; that un-inerted the page
    before the grid was skipped, and froze a vault of image thumbnails.
    """
    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 800", timeout=30,
               message="large grid ready")
    wait_until(page, "[...document.querySelectorAll('#grid img.thumb-img')].some(i => i.complete && i.naturalWidth > 0)",
               message="visible thumbs loaded")
    thumbs = lambda: sum(1 for kind, _ in REQUESTS if kind == "thumb")
    complete = lambda: page.evaluate(
        "[...document.querySelectorAll('#grid img.thumb-img')].filter(i => i.complete && i.naturalWidth > 0).length")
    srcs = lambda: page.evaluate("document.querySelectorAll('#grid img.thumb-img[src]').length")

    session = page.context.new_cdp_session(page)
    session.send("Emulation.setCPUThrottlingRate", {"rate": 8})

    open_settings(page)
    thumbs_before, complete_before, srcs_before = thumbs(), complete(), srcs()
    start = time.time()
    page.evaluate("history.back()")
    page.clock.run_for(50)  # popstate is queued under the test clock
    closed = page.evaluate("!document.querySelector('#settings-dialog[open]')")
    back_ms = (time.time() - start) * 1000
    check(closed, "Back closed Settings")
    check(back_ms < 1000, f"Back closed Settings in {back_ms:.0f}ms")
    extra_thumbs, extra_complete, extra_srcs = thumbs() - thumbs_before, complete() - complete_before, srcs() - srcs_before
    check(extra_thumbs <= 16, f"Back started {extra_thumbs} extra thumb fetches")
    check(extra_complete <= 16, f"Back finished {extra_complete} extra thumbs")
    check(extra_srcs <= 16, f"Back assigned src on {extra_srcs} extra thumbs")
    wait_until(page, "document.getElementById('grid').getClientRects().length > 0",
               message="the files are still shown")

    open_settings(page)
    thumbs_before, complete_before, srcs_before = thumbs(), complete(), srcs()
    start = time.time()
    page.keyboard.press("Escape")
    closed = page.evaluate("!document.querySelector('#settings-dialog[open]')")
    esc_ms = (time.time() - start) * 1000
    check(closed, "Escape closed Settings")
    check(esc_ms < 1000, f"Escape closed Settings in {esc_ms:.0f}ms")
    extra_thumbs, extra_complete, extra_srcs = thumbs() - thumbs_before, complete() - complete_before, srcs() - srcs_before
    check(extra_thumbs <= 16, f"Escape started {extra_thumbs} extra thumb fetches")
    check(extra_complete <= 16, f"Escape finished {extra_complete} extra thumbs")
    check(extra_srcs <= 16, f"Escape assigned src on {extra_srcs} extra thumbs")

    session.send("Emulation.setCPUThrottlingRate", {"rate": 1})


android_settings_back_and_escape_stay_snappy_in_a_large_vault.bulk_images = 800


@phone_scenario
def android_selection_stays_snappy_in_a_large_vault(page):
    """Entering selection, ticking one more item, and leaving must stay cheap.

    Walking every card, or toggling a page-wide 'selecting' style / file-area
    padding, used to freeze a large Android grid for seconds and left the
    checkmark late or missing. A vault of ~800 image thumbnails made that
    per-card work even heavier (decode). Closing the centred New folder
    dialog must also stay snappy (the grid is skipped only during that close).
    """
    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 800", timeout=30,
               message="large grid ready")
    wait_until(page, "[...document.querySelectorAll('#grid img.thumb-img')].some(i => i.complete && i.naturalWidth > 0)",
               message="visible thumbs loaded")
    thumbs = lambda: sum(1 for kind, _ in REQUESTS if kind == "thumb")
    complete = lambda: page.evaluate(
        "[...document.querySelectorAll('#grid img.thumb-img')].filter(i => i.complete && i.naturalWidth > 0).length")
    thumbs_before, complete_before = thumbs(), complete()
    first = page.locator("#grid .card").first
    start = time.time()
    long_press(page, first)
    wait_until(page, "document.body.classList.contains('selecting') && document.querySelectorAll('#grid .card.selected').length === 1",
               message="selection mode")
    enter_ms = (time.time() - start) * 1000
    check(enter_ms < 2000, f"entering selection took {enter_ms:.0f}ms with a large grid")
    extra_thumbs = thumbs() - thumbs_before
    extra_complete = complete() - complete_before
    check(extra_thumbs <= 16, f"long-press started {extra_thumbs} extra thumb fetches (had {thumbs_before})")
    check(extra_complete <= 16, f"long-press finished {extra_complete} extra thumbs (had {complete_before})")
    box = first.locator(".select-box")
    tick = "n => n.checked && getComputedStyle(n).backgroundImage.includes('svg')"
    check(box.evaluate(tick), "the pressed card shows its tick right after the first long press")
    check(box.evaluate("n => getComputedStyle(n).opacity") != "0", "the checkmark is visible")
    second = page.locator("#grid .card").nth(1)
    start = time.time()
    second.locator(".card-main").tap()
    wait_until(page, "document.querySelectorAll('#grid .card.selected').length === 2", message="second item")
    toggle_ms = (time.time() - start) * 1000
    check(toggle_ms < 2000, f"toggling one more item took {toggle_ms:.0f}ms")
    check(second.locator(".select-box").evaluate(tick), "the tapped card shows its tick at once")
    third = page.locator("#grid .card").nth(2)
    third.locator(".select-box").tap()
    page.clock.run_for(50)
    check(third.locator(".select-box").evaluate(tick), "a tapped tick box shows its tick at once")
    third.locator(".select-box").tap()
    page.clock.run_for(50)
    check(not third.locator(".select-box").evaluate("n => n.checked || getComputedStyle(n).backgroundImage.includes('svg')"),
          "a second tap on the tick box clears it at once")
    start = time.time()
    page.click("#fm-clear")
    wait_until(page, "!document.body.classList.contains('selecting')", message="selection cleared")
    leave_ms = (time.time() - start) * 1000
    check(leave_ms < 2000, f"leaving selection took {leave_ms:.0f}ms")

    phone_import(page, "New folder…")
    page.wait_for_selector("#name-dialog[open]")
    page.fill("#name-input", "Timed")
    start = time.time()
    page.click("#name-ok")
    wait_until(page, "!document.querySelector('#name-dialog[open]')", timeout=15,
               message="name dialog closed")
    close_ms = (time.time() - start) * 1000
    check(close_ms < 2000, f"New folder dialog close took {close_ms:.0f}ms with a large grid")
    wait_until(page, "document.getElementById('grid').getClientRects().length > 0",
               message="the files are still shown")


android_selection_stays_snappy_in_a_large_vault.bulk_images = 800


@phone_scenario
def android_clearing_a_tag_filter_stays_snappy_in_a_large_vault(page):
    """Clearing a tag filter that showed 2 of ~800 photos must not freeze.

    The phone froze 8-9 s after "Clear" (the click's own handlers took
    ~110 ms; the next frame took the rest): all ~800 cards were built and
    added in one go. The first screenful is now built at once and the rest
    in small steps, each in its own task.
    """
    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 800", timeout=30,
               message="large grid ready")
    long_press(page, page.locator("#grid .card.file").first)
    page.locator("#grid .card.file").nth(1).locator(".card-main").tap()
    page.click("#fm-tags")
    page.fill("#tag-input", "trip")
    page.click("#tag-add")
    wait_until(page, "document.getElementById('tag-status').textContent.length > 0", message="tagged")
    page.click("#tag-close")
    page.click("#fm-clear")
    page.clock.run_for(300)
    session = page.context.new_cdp_session(page)
    session.send("Performance.enable")
    session.send("Emulation.setCPUThrottlingRate", {"rate": 8})

    def metrics():
        m = {x["name"]: x["value"] for x in session.send("Performance.getMetrics")["metrics"]}
        return m["RecalcStyleDuration"] + m["LayoutDuration"], m["Nodes"]

    # Filter: few cards (this way was always quick).
    page.click("#m-nav-tags")
    page.click("#tag-cloud .cloud-tag")
    start = time.time()
    page.click("#m-browse-done")
    page.clock.run_for(16)
    check((time.time() - start) * 1000 < 1500, "applying the filter stays quick")
    wait_until(page, "document.querySelectorAll('#grid .card').length === 2", message="filtered")
    # Clear: the first frame builds only the first screenful.
    before_work, before_nodes = metrics()
    # Cards in the grid right after the click's handlers (before any frame).
    built = page.evaluate("""() => {
        document.getElementById('tag-bar-clear').click();
        return document.getElementById('grid').children.length;
    }""")
    page.clock.run_for(16)
    work, nodes = metrics()
    check(built <= 80, f"the click built {built} cards at once (first screenful only)")
    check(nodes - before_nodes < 2500, f"{nodes - before_nodes:.0f} new nodes before the next frame")
    check((work - before_work) * 1000 < 400, f"style+layout {1000 * (work - before_work):.0f}ms at 8x CPU")
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 800", timeout=30,
               message="the rest is built in steps")
    check(page.evaluate("document.querySelectorAll('#grid .card.selected').length") == 0, "no stray selection")
    check(page.evaluate("document.querySelectorAll('#grid img.thumb-img[src]').length") <= 60,
          "thumbnails only near the viewport")
    session.send("Emulation.setCPUThrottlingRate", {"rate": 1})


android_clearing_a_tag_filter_stays_snappy_in_a_large_vault.bulk_images = 800

@phone_scenario
def android_tag_then_select_again_stays_snappy_in_a_large_vault(page):
    """Tag a selection, close, clear, scroll far, long-press, tap: no stall.

    The sequence of a phone hang report (~800 photos): Tags → Add → Close,
    Clear, scroll, long-press a card, tap another. Every step must stay
    cheap, thumbnails must load only near the viewport, and the
    Diagnostics log must show the long press and the click's own cost.
    """
    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 800", timeout=30,
               message="large grid ready")
    session = page.context.new_cdp_session(page)
    session.send("Emulation.setCPUThrottlingRate", {"rate": 8})
    thumbs = lambda: sum(1 for kind, _ in REQUESTS if kind == "thumb")
    srcs = lambda: page.evaluate("document.querySelectorAll('#grid img.thumb-img[src]').length")

    def timed(label, action, done):
        start = time.time()
        action()
        wait_until(page, done, timeout=15, message=label)
        ms = (time.time() - start) * 1000
        check(ms < 2500, f"{label} took {ms:.0f}ms with a large grid")

    timed("long-press", lambda: long_press(page, page.locator("#grid .card").first),
          "document.querySelectorAll('#grid .card.selected').length === 1")
    timed("tap one more", lambda: page.locator("#grid .card").nth(1).locator(".card-main").tap(),
          "document.querySelectorAll('#grid .card.selected').length === 2")
    timed("Tags", lambda: page.click("#fm-tags"), "!!document.querySelector('#tag-dialog[open]')")
    page.fill("#tag-input", "trip")
    timed("Add", lambda: page.click("#tag-add"), "document.getElementById('tag-status').textContent.length > 0")
    timed("Close", lambda: page.click("#tag-close"),
          "!document.querySelector('#tag-dialog[open]') && !document.documentElement.classList.contains('modal-open')")
    timed("Clear", lambda: page.click("#fm-clear"), "!document.body.classList.contains('selecting')")
    before_thumbs, before_srcs = thumbs(), srcs()
    page.evaluate("document.getElementById('file-area').scrollTop = 30000")
    page.clock.run_for(300)
    check(srcs() - before_srcs <= 40, f"a jump assigned {srcs() - before_srcs} thumbnails")
    far = page.locator("#grid .card").nth(400)
    timed("long-press far down", lambda: long_press(page, far),
          "document.querySelectorAll('#grid .card.selected').length === 1")
    timed("tap far down", lambda: page.locator("#grid .card").nth(401).locator(".card-main").tap(),
          "document.querySelectorAll('#grid .card.selected').length === 2")
    check(thumbs() - before_thumbs <= 60, f"{thumbs() - before_thumbs} thumb fetches after the jump")
    check(page.evaluate("document.getElementById('grid').getClientRects().length > 0"), "the files are shown")
    session.send("Emulation.setCPUThrottlingRate", {"rate": 1})
    page.clock.run_for(1100)
    log = page.evaluate("localStorage.getItem('pyxis-diag')")
    check("click item" in log and "close #tag-dialog" in log, "the log has the steps")
    took = [int(m) for m in re.findall(r"click took (\d+)ms", log)]
    check(all(ms < 1500 for ms in took), f"click handlers took {took} ms")


android_tag_then_select_again_stays_snappy_in_a_large_vault.bulk_images = 800
android_tag_then_select_again_stays_snappy_in_a_large_vault.diag_live = True


FUZZ_STATE_JS = """(() => {
    const vis = (id) => { const n = document.getElementById(id); return !!n && !n.classList.contains('hidden'); };
    const onScreen = (n) => { const r = n.closest('.card').getBoundingClientRect();
        return r.height > 0 && r.bottom > 0 && r.top < innerHeight; };
    const grid = document.getElementById('grid');
    return {
        vault: vis('screen-vault'),
        dialogs: [...document.querySelectorAll('dialog[open]')].map(d => d.id),
        viewer: vis('viewer'),
        selected: document.querySelectorAll('#grid .card.selected').length,
        root: [...document.querySelectorAll('#grid .card.folder .card-label')].some(l => l.textContent === 'Vacation'),
        modalOpen: document.documentElement.classList.contains('modal-open'),
        gridSkipped: !!grid && getComputedStyle(grid).contentVisibility === 'hidden',
        gridShown: !!grid && grid.getClientRects().length > 0,
        // An empty view (e.g. a tag filter that matches nothing) hides the grid
        // on purpose and shows the empty-state note in its place.
        emptyShown: (() => { const n = document.getElementById('empty-note');
            return !!n && n.getClientRects().length > 0 && n.textContent.trim() !== ''; })(),
        modal: !!document.querySelector(':modal'),
        inert: !!(grid && grid.closest('[inert]')),
        longest: Math.max(0, ...(window.__fuzzLong.splice(0))),
        // The tick of every selected card is drawn; no unselected card has one.
        // The drawn tick (computed style) is read only for cards on screen:
        // off-screen cards are skipped (content-visibility: auto), and reading
        // their style would make this probe restyle every card itself (after a
        // dialog close un-skips the grid that was most of the "busy" time).
        unticked: [...document.querySelectorAll('#grid .card.selected .select-box')]
            .filter(b => !b.checked || (onScreen(b) && !getComputedStyle(b).backgroundImage.includes('svg'))).length,
        strayTicks: [...document.querySelectorAll('#grid .card:not(.selected) .select-box')]
            .filter(b => b.checked || (onScreen(b) && getComputedStyle(b).backgroundImage.includes('svg'))).length,
    };
})()"""


@phone_scenario
def android_random_stress_in_a_large_vault(page):
    """Seeded random taps, presses, dialogs, Back, viewer and scrolling on 800 photos.

    After every step: no main-thread block over the budget (8x CPU throttle),
    the grid is not left skipped/hidden with nothing open, no dialog is stuck
    open, and the page is not inert with no dialog open. A failure prints the
    seed and the steps, so PYXIS_FUZZ_SEED=<seed> replays it exactly.
    PYXIS_FUZZ_STEPS sets the number of steps (default 300).
    """
    seed = int(os.environ.get("PYXIS_FUZZ_SEED") or random.randrange(1, 10**6))
    steps = int(os.environ.get("PYXIS_FUZZ_STEPS") or 300)
    budget_ms = int(os.environ.get("PYXIS_FUZZ_BUDGET_MS") or 1000)
    rng = random.Random(seed)
    trail = []
    print(f"    fuzz seed {seed}, {steps} steps")

    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card').length >= 800", timeout=30,
               message="large grid ready")
    page.evaluate("""window.__fuzzLong = [];
        try { new PerformanceObserver(l => { for (const e of l.getEntries()) window.__fuzzLong.push(e.duration); })
              .observe({ entryTypes: ['longtask'] }); } catch {}""")
    session = page.context.new_cdp_session(page)
    session.send("Emulation.setCPUThrottlingRate", {"rate": 8})

    def fail(why):
        print(f"    FUZZ FAILED (seed {seed}) at step {len(trail)}: {why}")
        for i, step in enumerate(trail):
            print(f"      {i + 1:4} {step}")
        raise AssertionError(f"{why} (seed {seed}, step {len(trail)}; replay: PYXIS_FUZZ_SEED={seed} "
                             f"PYXIS_FUZZ_STEPS={len(trail)})")

    def state():
        return page.evaluate(FUZZ_STATE_JS)

    def on_screen_cards():
        return page.evaluate("""(() => {
            const h = innerHeight, out = [];
            document.querySelectorAll('#grid .card').forEach((c, i) => {
                const r = c.getBoundingClientRect();
                if (r.top > 60 && r.bottom < h - 160 && r.height > 0) out.push(i);
            });
            return out;
        })()""")

    def card(i):
        return page.locator("#grid .card").nth(i)

    def visible_now(sel):
        return page.evaluate("sel => { const n = document.querySelector(sel); "
                             "return !!n && n.getClientRects().length > 0 && !n.disabled; }", sel)

    def tap_item(s):
        if s["viewer"] or s["dialogs"]:
            return "tap_item: covered"
        cards = on_screen_cards()
        if not cards:
            return "tap: nothing on screen"
        i = rng.choice(cards)
        if s["selected"] and rng.random() < 0.4:
            card(i).locator(".select-box").tap(timeout=5000)
            return f"tap tick box {i}"
        card(i).locator(".card-main").tap(timeout=5000)
        return f"tap card {i}"

    def press_item(s, after=""):
        if s["viewer"] or s["dialogs"]:
            return "press_item: covered"
        cards = on_screen_cards()
        if not cards:
            return "press: nothing on screen"
        i = rng.choice(cards)
        was = page.evaluate("i => document.querySelectorAll('#grid .card')[i].classList.contains('selected')", i)
        start = time.time()
        long_press(page, card(i))
        # Press to the next frame, with the tick drawn on the pressed card.
        ticked = page.evaluate("""i => { const c = document.querySelectorAll('#grid .card')[i];
            const b = c.querySelector('.select-box');
            return c.classList.contains('selected') && b.checked && getComputedStyle(b).backgroundImage.includes('svg'); }""", i)
        ms = (time.time() - start) * 1000
        if ms > budget_ms + 1500:  # long_press itself sends two events and runs 700 ms of page time
            fail(f"long-press{after} took {ms:.0f}ms")
        if not was and not ticked:
            fail(f"long-press{after}: card {i} is not shown ticked right away")
        return f"long-press card {i}{after}"

    def press_after_dialog(s):
        if s["viewer"] or s["dialogs"]:
            return "press after dialog: covered"
        kind = rng.choice(["settings", "new folder", "tags"])
        if kind == "tags" and not s["selected"]:
            kind = "settings"
        what = {"settings": settings, "new folder": new_folder, "tags": tags}[kind](s)
        page.clock.run_for(50)
        return what + " -> " + press_item(state(), after=f" right after {kind}")

    def clear(s):
        if s["viewer"] or s["dialogs"]:
            return "clear: covered"
        if visible_now("#fm-clear"):
            page.click("#fm-clear")
            return "clear selection"
        if visible_now("#m-select-all") and rng.random() < 0.3:
            page.click("#m-select-all")
            return "select all"
        return "clear: not selecting"

    def tags(s):
        if not s["selected"] or s["viewer"] or s["dialogs"] or not visible_now("#fm-tags"):
            return "tags: nothing selected"
        page.click("#fm-tags")
        page.wait_for_selector("#tag-dialog[open]", timeout=5000)
        what = "tags open"
        if rng.random() < 0.5:
            page.fill("#tag-input", f"t{rng.randrange(5)}")
            page.click("#tag-add")
            wait_until(page, "document.getElementById('tag-status').textContent.length > 0 || "
                       "!document.getElementById('tag-error').classList.contains('hidden')", timeout=10,
                       message="tag added")
            what += ", add"
        how = rng.choice(["button", "escape", "back"])
        if how == "button":
            page.click("#tag-close")
        elif how == "escape":
            page.keyboard.press("Escape")
        else:
            page.evaluate("history.back()")
        page.clock.run_for(100)
        if page.evaluate("!!document.querySelector('#tag-dialog[open]')"):
            fail(f"tag dialog stuck open after close by {how}")
        return f"{what}, close by {how}"

    def new_folder(s):
        if s["dialogs"] or s["viewer"] or not visible_now("#m-fab"):
            return "new folder: not now"
        phone_import(page, "New folder…")
        page.wait_for_selector("#name-dialog[open]", timeout=5000)
        page.click("#name-cancel")
        page.clock.run_for(100)
        if page.evaluate("!!document.querySelector('#name-dialog[open]')"):
            fail("New folder dialog stuck open after Cancel")
        return "new folder, cancel"

    def settings(s):
        if s["dialogs"] or s["viewer"] or not visible_now("#m-nav-settings"):
            return "settings: not now"
        open_settings(page)
        how = rng.choice(["button", "button", "back", "escape"])
        if how == "button":
            page.click("#settings-close")
        elif how == "escape":
            page.keyboard.press("Escape")
        else:
            page.evaluate("history.back()")
        page.clock.run_for(100)
        if page.evaluate("!!document.querySelector('#settings-dialog[open]')"):
            fail(f"Settings stuck open after close by {how}")
        return f"settings, close by {how}"

    def back(s):
        # Back at the top of the vault locks it: only when there is a step to undo.
        if not (s["dialogs"] or s["viewer"] or s["selected"] or not s["root"]):
            return "back: would lock, skipped"
        page.evaluate("history.back()")
        page.clock.run_for(50)
        return "back"

    def escape(s):
        page.keyboard.press("Escape")
        return "escape"

    def swipe(s):
        if not s["viewer"]:
            return "swipe: viewer closed"
        w = page.viewport_size["width"]
        y = page.viewport_size["height"] / 2
        d = rng.choice([-1, 1])
        x0, x1 = w / 2 - d * w * 0.3, w / 2 + d * w * 0.3
        stage_touch(page, "pointerdown", x0, y)
        page.clock.run_for(16)
        stage_touch(page, "pointermove", (x0 + x1) / 2, y)
        page.clock.run_for(16)
        stage_touch(page, "pointermove", x1, y)
        page.clock.run_for(16)
        stage_touch(page, "pointerup", x1, y)
        return f"viewer swipe {'next' if d > 0 else 'previous'}"

    def tag_filter(s):
        if s["viewer"] or s["dialogs"] or not visible_now("#m-nav-tags"):
            return "tag filter: not now"
        page.click("#m-nav-tags")
        page.wait_for_selector("#m-browse-sheet[open]", timeout=5000)
        if not visible_now("#tag-cloud"):
            page.click("#tab-tags")
        tags = page.locator("#tag-cloud .cloud-tag")
        what = "tag filter: no tags yet"
        if tags.count():
            tags.nth(rng.randrange(tags.count())).click()
            what = "tag filter"
        page.click("#m-browse-done")
        page.clock.run_for(100)
        if page.evaluate("!!document.querySelector('#m-browse-sheet[open]')"):
            fail("browse sheet stuck open after Done")
        return what

    def tag_clear(s):
        if s["viewer"] or s["dialogs"] or not visible_now("#tag-bar-clear"):
            return "tag clear: no filter"
        start = time.time()
        page.click("#tag-bar-clear")
        page.clock.run_for(16)
        ms = (time.time() - start) * 1000
        if ms > budget_ms:
            fail(f"clearing the tag filter took {ms:.0f}ms")
        return "tag clear"

    def scroll(s):
        if s["viewer"] or s["dialogs"]:
            return "scroll: covered"
        top = rng.choice([0, rng.randrange(0, 60000), rng.randrange(0, 2000)])
        page.evaluate(f"document.getElementById('file-area').scrollTop = {top}")
        return f"scroll to {top}"

    actions = [(tap_item, 15), (press_item, 8), (press_after_dialog, 5), (clear, 5), (tags, 6), (new_folder, 3), (settings, 4),
               (back, 9), (escape, 3), (swipe, 6), (scroll, 10), (tag_filter, 4), (tag_clear, 4)]
    funcs = [a for a, _ in actions]
    weights = [w for _, w in actions]

    for _ in range(steps):
        s = state()
        if not s["vault"]:
            trail.append("(vault locked: unlock again)")
            session.send("Emulation.setCPUThrottlingRate", {"rate": 1})
            page.evaluate("history.state?.pyxisBack || null")
            phone_unlock(page)
            session.send("Emulation.setCPUThrottlingRate", {"rate": 8})
            s = state()
        action = rng.choices(funcs, weights)[0]
        trail.append(action.__name__)
        try:
            trail[-1] = action(s)
        except AssertionError:
            raise
        except Exception as e:  # noqa: BLE001 - a step that could not run is a finding too
            fail(f"{trail[-1]} raised {type(e).__name__}: {str(e).splitlines()[0][:160]}")
        page.clock.run_for(300)
        start = time.time()
        s = state()
        round_trip = (time.time() - start) * 1000
        if round_trip > budget_ms:
            fail(f"main thread busy {round_trip:.0f}ms after the step")
        if s["longest"] > budget_ms:
            fail(f"a {s['longest']:.0f}ms long task")
        if s["vault"] and not s["dialogs"] and not s["viewer"]:
            if s["modalOpen"] or s["gridSkipped"]:
                fail("the file grid is still skipped (modal-open) with no dialog open")
            if not s["gridShown"] and not s["emptyShown"]:
                fail("the file grid is hidden with no dialog open (and no empty-state note)")
        if not s["dialogs"] and (s["modal"] or s["inert"]):
            fail("the page is inert with no dialog open")
        if s["unticked"] or s["strayTicks"]:
            fail(f"tick marks out of step: {s['unticked']} selected without a tick, {s['strayTicks']} ticked but not selected")
    session.send("Emulation.setCPUThrottlingRate", {"rate": 1})
    done = {}
    for step in trail:
        key = step.split(":")[0].split(" card")[0].split(" to ")[0]
        done[key] = done.get(key, 0) + 1
    print(f"    fuzz ok: {steps} steps, seed {seed}: {done}")


android_random_stress_in_a_large_vault.bulk_images = 800


@phone_scenario
def android_long_press_contextmenu_is_cancelled_at_once(page):
    """A phone long press fires "contextmenu" on the card: cancel it first, nothing else.

    On the phone every long press froze the page ~10 s inside that event
    (the WebView's own long-press handling). It must be cancelled before
    anything else, open no menu, and change nothing; thumbnails are never
    the target of a touch.
    """
    phone_unlock(page)
    wait_until(page, "document.querySelectorAll('#grid .card.file img.thumb-img[src]').length > 0", timeout=30,
               message="thumbs shown")
    result = page.evaluate("""() => {
        const card = [...document.querySelectorAll('#grid .card.file')].find(c => c.querySelector('img.thumb-img[src]'));
        const img = card.querySelector('img.thumb-img');
        const r = img.getBoundingClientRect();
        const x = r.left + r.width / 2, y = r.top + r.height / 2;
        const hit = document.elementFromPoint(x, y);
        const before = document.querySelectorAll('#grid .card.selected').length;
        const e = new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: x, clientY: y, button: 2 });
        const t = performance.now();
        hit.dispatchEvent(e);
        return {
            prevented: e.defaultPrevented, ms: performance.now() - t,
            hitIsImg: hit.tagName === 'IMG', hitInCard: card.contains(hit),
            menuShown: !document.getElementById('context-menu').classList.contains('hidden'),
            selectedChanged: document.querySelectorAll('#grid .card.selected').length !== before,
            imgStyle: [getComputedStyle(img).pointerEvents, getComputedStyle(img).webkitTouchCallout, getComputedStyle(img).webkitUserDrag],
            cardStyle: [getComputedStyle(card).webkitTouchCallout, getComputedStyle(card).userSelect, getComputedStyle(card).webkitUserDrag],
            draggable: [card.draggable, img.draggable],
        };
    }""")
    check(result["prevented"], "the long-press contextmenu is cancelled")
    check(not result["menuShown"], "no item menu opens")
    check(not result["selectedChanged"], "the event itself selects nothing (the long-press timer does)")
    check(result["ms"] < 20, f"handling it took {result['ms']:.1f}ms")
    check(result["hitInCard"] and not result["hitIsImg"], "a touch on the thumbnail hits the card, not the image")
    # Desktop Chrome has no computed -webkit-touch-callout (None); Android does.
    callout = ("none", None)
    img_style, card_style = result["imgStyle"], result["cardStyle"]
    check(img_style[0] == "none" and img_style[1] in callout and img_style[2] == "none", f"thumbnail touch styles: {img_style}")
    check(card_style[0] in callout and card_style[1:] == ["none", "none"], f"card touch styles: {card_style}")
    check(result["draggable"] == [False, False], "cards and thumbnails are not draggable")


@phone_scenario
def android_diagnostics_log_records_the_settings_close_path(page):
    """Settings → About → Diagnostics: steps and timings, kept across a restart, no names."""
    phone_unlock(page)
    open_settings(page)
    page.click("#settings-close")
    wait_until(page, "!document.querySelector('dialog[open]')", message="settings closed")
    page.evaluate("window.__mock.lag = { worstMs: 4200, waitingMs: 0 }")
    page.clock.run_for(2500)
    open_settings(page)
    page.click("#diag-box summary")
    wait_until(page, "document.getElementById('diag-log').value.includes('close #settings-dialog')", message="log filled")
    log = page.evaluate("document.getElementById('diag-log').value")
    for step in ("open #settings-dialog", "click #settings-close", "submit #settings-form", "close #settings-dialog",
                 "invoke vault_details", "done vault_details", "main thread delayed 4200ms"):
        check(step in log, f"log has {step!r}")
    check("start " in log and "Pyxis 0.1.0 testhash" in log, "start line names the build and commit")
    names = page.evaluate("window.__mock.entries.map(e => e.name.split('/').pop())")
    leaked = [n for n in names if n and n in log]
    check(not leaked, f"no file names in the log: {leaked[:3]}")
    # Survives a restart (a force-close after a freeze). A step still in
    # flight then (here: a click whose handlers never returned) is named.
    # Written before the page's scripts run, so no later step can clear it.
    page.add_init_script("""if (sessionStorage.getItem('fake-hang')) {
        sessionStorage.removeItem('fake-hang');
        localStorage.setItem('pyxis-diag-flight', 'click item ' + Date.UTC(2026, 10, 15, 21, 41, 13, 532));
    }""")
    page.evaluate("sessionStorage.setItem('fake-hang', '1')")
    page.reload()
    wait_until(page, "document.documentElement.dataset.platform === 'android'", message="reloaded")
    stored = page.evaluate("localStorage.getItem('pyxis-diag')")
    check("close #settings-dialog" in stored and "previous run last alive" in stored, "kept across a restart")
    check("previous run hung in click item since 21:41:13.532" in stored, "names the step a frozen run was in")
    check(page.evaluate("localStorage.getItem('pyxis-diag-flight')") == "", "the old marker is cleared")
    phone_unlock(page)
    open_settings(page)
    page.click("#diag-box summary")
    page.click("#diag-clear")
    check("close #settings-dialog" not in page.evaluate("document.getElementById('diag-log').value"), "Clear empties it")


android_diagnostics_log_records_the_settings_close_path.diag_live = True


def main():
    SHOTS.mkdir(exist_ok=True)
    if not VIDEO_TESTS:
        print("NOTE: ffmpeg not found, video scenarios skipped")
    chrome = "/usr/bin/google-chrome"
    mock_js = (HERE / "mock-tauri.js").read_text()
    failures = 0
    with sync_playwright() as p:
        # Autoplay without a click, like in the real app window.
        launch = {"headless": True, "args": ["--autoplay-policy=no-user-gesture-required"]}
        if os.path.exists(chrome):
            launch["executable_path"] = chrome
        browser = p.chromium.launch(**launch)
        only = os.environ.get("UI_ONLY")  # e.g. UI_ONLY=slideshow to run a subset
        for fn in RESULTS:
            if only and only not in fn.__name__:
                continue
            phone = getattr(fn, "phone", False)
            if phone:
                viewport = getattr(fn, "viewport", PHONE)  # phone_sizes: one run per size
                context = browser.new_context(viewport=viewport, has_touch=True, is_mobile=True, device_scale_factor=2)
            else:
                context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()
            problems = []
            if os.environ.get("UI_DEBUG"):
                page.on("console", lambda m: print("   [console]", m.text))
            page.on("pageerror", lambda e: problems.append(f"page error: {e}"))
            page.on("console", lambda m: problems.append(f"console {m.type}: {m.text}")
                    if m.type == "error" and "Failed to load resource" not in m.text
                    or "Content Security Policy" in m.text else None)
            page.on("dialog", lambda d: (problems.append(f"unexpected dialog: {d.message}"), d.dismiss()))
            context.route("http://app.test/**", serve_app)
            context.route("http://pyxis.test/**", serve_gv)
            platform_js = 'window.__MOCK_PLATFORM = "android";\n' if phone else ""
            if getattr(fn, "anywhere", False):
                platform_js += "window.__MOCK_ANYWHERE = true;\n"
            live = "window.__PYXIS_DIAG_QUIET = false;\n" if getattr(fn, "diag_live", False) else ""
            if getattr(fn, "diag_live", False) or getattr(fn, "diag_on", False):
                live += "localStorage.setItem('pyxis-diag-on', '1');\n"  # the Settings switch (off by default)
            file_list = (FILES
                         + [(f"pic-{i:04}.txt", 0, 1200) for i in range(getattr(fn, "bulk_files", 0))]
                         + [(f"pic-{i:04}.jpg", 1280, 800) for i in range(getattr(fn, "bulk_images", 0))])
            BY_ID.clear()
            BY_ID.update({hex_id(i + 1): f for i, f in enumerate(file_list)})
            files_js = json.dumps([[n, (w * h // 3 if w else h)] for n, w, h in file_list])
            page.add_init_script(f"{platform_js}window.__MOCK_FILES = {files_js};\n{mock_js}\n{live}")
            page.clock.install()
            page.goto(f"{APP}/index.html")
            try:
                fn(page)
                if problems:
                    raise AssertionError("; ".join(problems))
                print(f"PASS  {fn.__name__}")
            except Exception as e:  # noqa: BLE001 - report every failure
                failures += 1
                print(f"FAIL  {fn.__name__}: {e}")
                traceback.print_exc(limit=3)
                page.screenshot(path=str(SHOTS / f"FAIL-{fn.__name__}.png"))
            context.close()
        browser.close()
    total = len([f for f in RESULTS if not os.environ.get("UI_ONLY") or os.environ["UI_ONLY"] in f.__name__])
    print(f"\n{total - failures}/{total} UI scenarios passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
