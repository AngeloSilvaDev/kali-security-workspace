"""Bounded read-only loopback load check against a disposable instance."""
import argparse
import concurrent.futures
import json
import statistics
import time
import urllib.request

import psutil


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=60, choices=range(10, 601))
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--pid", type=int, required=True)
    args = parser.parse_args()
    process = psutil.Process(args.pid)
    paths = ["/api/health", "/api/summary", "/api/dashboard", "/api/jobs?summary=true"]
    samples, errors, rss = [], [], []
    start = time.monotonic()

    def request(path):
        before = time.monotonic()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{args.port}{path}", timeout=5) as result:
                json.load(result)
                return (time.monotonic()-before)*1000, None
        except Exception as exc:
            return 0, type(exc).__name__

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        while time.monotonic()-start < args.seconds:
            for latency, error in pool.map(request, paths):
                if error:
                    errors.append(error)
                else:
                    samples.append(latency)
            rss.append(process.memory_info().rss / 2**20)
            time.sleep(.5)
    data = {"seconds": round(time.monotonic()-start,2), "success": len(samples), "errors": len(errors),
            "error_types": sorted(set(errors)), "p50_ms": round(statistics.median(samples),2) if samples else None,
            "p95_ms": round(sorted(samples)[int(.95*(len(samples)-1))],2) if samples else None,
            "rss_start_mib": round(rss[0],2), "rss_peak_mib": round(max(rss),2), "rss_end_mib": round(rss[-1],2)}
    print(json.dumps(data, indent=2))
    raise SystemExit(bool(errors or not samples))


if __name__ == "__main__":
    main()
