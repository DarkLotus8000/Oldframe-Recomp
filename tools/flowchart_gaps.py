"""Shared flowchart helper for the remaining Python translation stages."""

import bisect

def flowchart_gaps(function, decoded):
    root = function["start"]
    spans = []
    empty = []
    for start_delta, end_delta, successors in function.get("basic_blocks", ()):
        start, end = root + start_delta, root + end_delta
        first = bisect.bisect_left(decoded, start)
        last = bisect.bisect_left(decoded, end)
        if first < last:
            spans.append((first, last))
        else:
            empty.append({"start": start, "end": end, "function": root,
                          "successors": [root + delta for delta in successors]})
    outside = []
    cursor = 0
    for first, last in sorted(spans):
        if first > cursor:
            outside.extend(decoded[cursor:first])
        cursor = max(cursor, last)
    outside.extend(decoded[cursor:])
    return empty, outside
