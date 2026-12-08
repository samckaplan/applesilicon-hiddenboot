"""Exercise the rendered picker demo with the runner's Chrome and ChromeDriver."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def check_demo(page, endpoint, profile):
    def call(method, path, payload=None, timeout=15):
        data = json.dumps(payload).encode() if payload is not None else None
        request = Request(endpoint + path, data, {"Content-Type": "application/json"}, method=method)
        try:
            with urlopen(request, timeout=timeout) as response:
                return json.load(response)["value"]
        except HTTPError as error:
            details = json.load(error)["value"]
            raise RuntimeError(f"WebDriver {method} {path}: {details['message']}") from error

    session = call("POST", "/session", {
        "capabilities": {"alwaysMatch": {
            "browserName": "chrome",
            "goog:chromeOptions": {"args": [
                "--headless", "--remote-debugging-pipe", "--disable-background-networking",
                "--window-size=1000,900", f"--user-data-dir={profile}",
            ]},
        }},
    }, timeout=60)["sessionId"]
    base = f"/session/{session}"

    def script(source):
        return call("POST", base + "/execute/sync", {"script": source, "args": []})

    def click(selector):
        element = call("POST", base + "/element", {"using": "css selector", "value": selector})
        element_id = element["element-6066-11e4-a52e-4f735466cecf"]
        call("POST", base + f"/element/{element_id}/click", {})

    def state():
        return script("""
            const preview = document.querySelector('#hb-picker-preview');
            const secondary = preview.querySelector('button[data-option="secondary"]');
            const visible = (element) => element.checkVisibility({
                opacityProperty: true, visibilityProperty: true,
            });
            const box = secondary.getBoundingClientRect();
            const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
            return {
                artwork: ['icon', 'label'].map(part => visible(secondary.querySelector(`[data-part="${part}"]`))),
                settings: visible(preview.querySelector('#hb-demo-settings-secondary')),
                size: [box.width, box.height],
                target: hit === secondary || secondary.contains(hit),
            };
        """)

    toggle = "#hb-hide-artwork"
    secondary = 'button[data-option="secondary"]'
    try:
        call("POST", base + "/url", {"url": page.as_uri()})
        normal = state()
        assert normal["artwork"] == [True, True] and normal["settings"], normal

        click(toggle)
        concealed = state()
        assert concealed == {**normal, "artwork": [False, False], "target": True}, concealed
        click(secondary)
        status = script("return document.querySelector('#hb-demo-status').textContent;")
        assert "Secondary macOS selected" in status, status

        click(toggle)
        assert state()["artwork"] == [True, True], "Artwork did not return"

        call("POST", base + "/goog/cdp/execute", {
            "cmd": "Emulation.setDeviceMetricsOverride",
            "params": {"width": 320, "height": 800, "deviceScaleFactor": 1, "mobile": False},
        })
        assert script("return innerWidth === 320 && document.documentElement.scrollWidth <= 320;"), (
            "Demo overflows a 320px viewport"
        )
        print("Chrome verified hidden artwork, live click target, Startup Disk visibility, restore and 320px layout")
    finally:
        call("DELETE", base)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("page", type=Path)
    page = parser.parse_args().page.resolve(strict=True)
    driver = shutil.which("chromedriver") or Path(os.environ.get("CHROMEWEBDRIVER", "")) / "chromedriver"
    with tempfile.TemporaryDirectory(prefix="picker-demo-") as scratch:
        log = Path(scratch) / "chromedriver.log"
        with log.open("w") as output, subprocess.Popen(
            [driver, "--port=0"], stdout=output, stderr=subprocess.STDOUT
        ) as server:
            try:
                for _ in range(100):
                    port = re.search(r"started successfully on port (\d+)", log.read_text())
                    if port:
                        try:
                            check_demo(page, f"http://127.0.0.1:{port[1]}", Path(scratch) / "profile")
                        except TimeoutError as error:
                            raise RuntimeError(f"ChromeDriver request timed out\n{log.read_text()}") from error
                        break
                    if server.poll() is not None:
                        raise RuntimeError(log.read_text())
                    time.sleep(0.1)
                else:
                    raise RuntimeError(f"ChromeDriver did not start\n{log.read_text()}")
            finally:
                server.terminate()
