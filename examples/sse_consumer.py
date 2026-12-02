"""Print one SSE data frame; pass the full stream URL as the first argument."""
import json
import os
import sys
from urllib.request import Request, urlopen

request = Request(sys.argv[1], headers={"Accept": "text/event-stream"})
request.add_unredirected_header("Authorization", "Bearer " + os.environ["POLYZING_KEY"])
if cursor := os.environ.get("LAST_EVENT_ID"):
    request.add_header("Last-Event-ID", cursor)
with urlopen(request, timeout=30) as response:
    if response.headers.get_content_type() != "text/event-stream":
        raise SystemExit("Expected an SSE response")
    fields, data = {}, []
    for raw in response:
        line = raw.decode("utf-8").rstrip("\r\n")
        if not line:
            if data:
                print(json.dumps({**fields, "data": json.loads("\n".join(data))}))
                sys.exit(0)
            fields.clear()  # keepalive frames carry no data
        field, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if field == "data":
            data.append(value)
        elif field in ("event", "id"):
            fields[field] = value
raise SystemExit("Stream ended before a data frame arrived")
