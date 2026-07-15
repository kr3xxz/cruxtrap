"""Run ML predictions on all attack events and generate real honeypot interactions."""

import asyncio, json, os, sys, subprocess, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from ml.classifier import MLClassifier, RECENT_PREDICTIONS

ml = MLClassifier()
ml.load_models()

if not ml._loaded:
    print("ML model not loaded — train first!")
    sys.exit(1)

print(f"Model loaded. Classes: {ml.label_encoder.classes_}")


async def predict_from_db():
    import asyncpg
    dsn = os.environ.get("DATABASE_URL", "postgresql://cruxtrap:change-me@localhost:5432/cruxtrap")
    conn = await asyncpg.connect(dsn)
    rows = await conn.fetch("SELECT * FROM attack_events ORDER BY timestamp DESC")
    await conn.close()
    return [dict(r) for r in rows]


def run_predictions(events):
    results = {"by_type": {}, "confidences": [], "anomalies": 0, "total": 0, "errors": 0}

    for i, evt in enumerate(events):
        try:
            for field in ("data",):
                val = evt.get(field)
                if isinstance(val, str) and val.strip():
                    try:
                        evt[field] = json.loads(val)
                    except Exception:
                        evt[field] = {} if field == "data" else ""
                elif val is None:
                    evt[field] = {} if field == "data" else ""

            result = ml.predict(evt)
            at = result.get("attack_type", "unknown")
            results["by_type"][at] = results["by_type"].get(at, 0) + 1
            results["confidences"].append(result.get("confidence", 0))
            if result.get("is_anomaly"):
                results["anomalies"] += 1
            results["total"] += 1
        except Exception as e:
            results["errors"] += 1
            if results["errors"] <= 3:
                print(f"  Error on event {i}: {e}")

        if (i + 1) % 500 == 0:
            print(f"  Processed {i+1}/{len(events)}...")

    return results


def interact_honeypots():
    print("\n=== Interacting with honeypots ===")

    cmds = [
        ("SSH connect", "timeout 5 ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -p 2222 root@localhost 2>&1 || true"),
        ("HTTP request", "timeout 3 curl -s http://localhost:8080/wp-login.php 2>&1 | head -3 || true"),
        ("FTP login", "timeout 5 sh -c 'echo -e \"open localhost 2121\\nuser admin admin123\\nls\\nquit\" | ftp -p -n 2>&1' || true"),
    ]

    for label, cmd in cmds:
        print(f"\n--- {label} ---")
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
            out = (result.stdout or "")[:200] + (result.stderr or "")[:200]
            print(out[:300])
        except Exception as e:
            print(f"Error: {e}")


async def main():
    print("Fetching events from PostgreSQL...")
    events = await predict_from_db()
    print(f"Fetched {len(events)} events")

    # Clear existing predictions so they refresh
    RECENT_PREDICTIONS.clear()

    print(f"Running ML predictions on {len(events)} events...")
    results = run_predictions(events)

    print(f"\n=== Results ===")
    print(f"Total: {results['total']}, Errors: {results['errors']}, Anomalies: {results['anomalies']}")
    print(f"Avg confidence: {sum(results['confidences'])/len(results['confidences']):.4f}" if results['confidences'] else "N/A")
    print(f"\nDistribution:")
    for at, count in sorted(results["by_type"].items(), key=lambda x: -x[1]):
        print(f"  {at:30s}: {count:5d} ({count/results['total']*100:5.1f}%)")

    print(f"\nPrediction buffer size: {len(RECENT_PREDICTIONS)}")

    # Interact with real honeypots
    interact_honeypots()

    print("\nDone! Refresh the dashboard at http://localhost:5173")


if __name__ == "__main__":
    asyncio.run(main())
