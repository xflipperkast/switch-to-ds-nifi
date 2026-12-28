"""Compare one NiFiBoundary log run with the upstream parser test output."""
import argparse
import csv
from pathlib import Path

def read_console(path):
    fields = {}
    if path:
        # Never combine runs after a cancellation or a lost connection.
        log = path.read_text(encoding="ascii").rsplit("NiFiTest 0.46", 1)[-1]
        for line in log.splitlines():
            if not line.startswith("FIELD "):
                continue
            _, stage, label, size, data = line.split()
            key = (stage, label)
            if key in fields:
                raise ValueError(f"duplicate {key}")
            raw = bytes.fromhex(data)
            if len(raw) != (32 if stage == "input" else 33):
                raise ValueError(f"unexpected field width {key}")
            fields[key] = (int(size), raw)
    return fields

def compare(reference, fields):
    seen = set()
    for line in reference.read_text(encoding="ascii").splitlines():
        if not line.startswith("REF "):
            continue
        _, label, n, data, prefix, quoted, encoded, count, decoded = line.split()
        raw = bytes.fromhex(data)
        if label in seen or len(raw) != int(n) or not 1 <= int(n) <= 32:
            raise ValueError(label)
        seen.add(label)
        if data != decoded or encoded != data or count != n:
            raise ValueError(f"lossy reference conversion {label}")
        truncated = raw.split(b"\0", 1)[0]
        if len(truncated) != int(prefix) or bytes.fromhex(quoted) != b'"'+truncated+b'"':
            raise ValueError(f"unexpected quoted result {label}")
        row = dict(case=label, length=n, input_hex=data, quoted_reference_hex=quoted,
                   quoted_length=prefix, unquoted_reference_text=encoded, decoded_hex=decoded)
        for stage in ("input", "host-libnx", "join-libnx", "host-reply"):
            field = fields.get((stage,label))
            row[stage+"_len"] = field[0] if field else ""
            row[stage+"_field_hex"] = field[1].hex() if field else ""
            if field and stage != "host-reply":
                if field != (int(n),raw.ljust(32 if stage=="input" else 33,b"\0")):
                    raise ValueError(f"pre-send mismatch {stage} {label}")
        reply = fields.get(("host-reply",label))
        row["host_exact"] = "unobserved" if reply is None else str(
            reply[0]==len(raw) and reply[1][:len(raw)]==raw)
        row["join_reply"] = "not sent"
        row["firmware"] = "unobserved"
        yield row
    if len(seen)!=9 or any(label not in seen for _,label in fields):
        raise ValueError("unexpected vector set")

if __name__=="__main__":
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument("reference",type=Path)
    args.add_argument("output",type=Path)
    args.add_argument("--console",type=Path)
    opts=args.parse_args()
    rows=list(compare(opts.reference,read_console(opts.console)))
    with opts.output.open("w",encoding="ascii",newline="") as out:
        writer=csv.DictWriter(out,fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print(row["case"],row["length"],row["host-reply_len"],row["host_exact"])
