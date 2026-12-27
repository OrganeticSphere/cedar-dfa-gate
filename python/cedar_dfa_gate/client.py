"""Single-owner JSON-lines client. Use as a context manager."""
import json
import queue
import subprocess
import threading
import time


class CedarSubprocessGate:
    def __init__(self, executable="cedar-dfa-gate", deadline_ms=1000):
        self.command = [str(executable), "worker"]
        self.deadline_ms = deadline_ms
        self.request_id = 0
        self.proc = None
        self._open()

    @staticmethod
    def _pump(proc, requests, replies):
        try:
            while (data := requests.get()) is not None:
                proc.stdin.write(data)
                proc.stdin.flush()
                replies.put(proc.stdout.readline())
        except (ValueError, OSError):
            replies.put(b"")

    def _open(self):
        self.requests, self.replies = queue.Queue(), queue.Queue()
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.thread = threading.Thread(target=self._pump, daemon=True,
                                       args=(self.proc, self.requests, self.replies))
        self.thread.start()
        if self._exchange({"request_id": 0, "op": "ping"}, 10000) != {"request_id": 0, "ready": True}:
            self.close()
            raise RuntimeError("handshake failed")

    def _exchange(self, request, ms):
        end = time.monotonic() + ms / 1000
        try:
            self.requests.put((json.dumps(request, allow_nan=False) + "\n").encode())
            reply = json.loads(self.replies.get(timeout=max(0, end - time.monotonic())))
            if time.monotonic() < end and isinstance(reply, dict):
                if type(reply.get("request_id")) is int and reply["request_id"] == request["request_id"]:
                    return reply
        except (queue.Empty, ValueError, TypeError):
            pass
        return None

    def check(self, op, **fields):
        if self.proc is None:
            return False
        self.request_id += 1
        result = self._exchange(dict(fields, op=op, request_id=self.request_id), self.deadline_ms)
        if result is None or type(result.get("allow")) is not bool or len(result) != 2:
            self.close()
            try:
                self._open()
            except (OSError, RuntimeError):
                pass
            return False
        return result["allow"]

    def close(self):
        if self.proc is not None:
            self.requests.put(None)
            self.proc.kill()
            self.proc.wait()
            self.thread.join()
            self.proc.stdin.close()
            self.proc.stdout.close()
            self.proc = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
