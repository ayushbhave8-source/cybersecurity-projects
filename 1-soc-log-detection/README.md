# SOC Log Detection
Detects brute-force logons in Windows-style security events.

    python generate_logs.py
    python detect.py
    python -m unittest discover -s tests -t .

**Splunk:** upload `logs.csv` (Add Data > Upload, source type `csv`, index `main`), set time range to All time, and run each query in `splunk/queries.spl`. Save query 1 as an alert and 2-3 as dashboard panels, then add screenshots here.

Sample data is synthetic. Splunk buckets use fixed 5-minute windows; the Python script uses a sliding window.
