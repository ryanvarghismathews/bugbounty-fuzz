"""In-process cache shared by the model workers on one machine."""
import zmq

_store = {}


def serve_cache():
    ctx = zmq.Context()
    sock = ctx.socket(zmq.REP)
    sock.bind("tcp://127.0.0.1:5571")
    while True:
        key, value = sock.recv_pyobj()
        if value is not None:
            _store[key] = value
        sock.send_pyobj(_store.get(key))
