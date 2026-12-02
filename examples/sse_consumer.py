"""Print one PolyZing SSE data frame from the supplied stream URL."""
import json, os, sys
from urllib.request import Request, urlopen
request = Request(sys.argv[1], headers={"Accept": "text/event-stream"})
request.add_unredirected_header("Authorization", "Bearer " + os.environ["POLYZING_KEY"])
if cursor := os.environ.get("LAST_EVENT_ID"):
    request.add_header("Last-Event-ID", cursor)
with urlopen(request, timeout=30) as response:
    if response.headers.get_content_type() != "text/event-stream": raise SystemExit("Expected an SSE response")
    fields, data = {}, []
    for raw in response:
        field, _, value = raw.decode("utf-8").rstrip("\r\n").partition(":")
        if field == "data":
            data.append(value.removeprefix(" "))
        elif field in ("event", "id"):
            fields[field] = value.removeprefix(" ")
        elif raw in (b"\n", b"\r\n") and data:
            print(json.dumps({**fields, "data": json.loads("\n".join(data))}))
            sys.exit(0)
raise SystemExit("Stream ended before a data frame arrived")
