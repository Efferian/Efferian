import json
import sys

request = json.load(sys.stdin)
print(json.dumps({"count": len(request["items"])}))
