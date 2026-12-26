"""Worker that runs jobs sent by the scheduler over ZeroMQ."""
import zmq

from .jobs import run_job

PORT = 5560


def serve():
    ctx = zmq.Context()
    sock = ctx.socket(zmq.REP)
    sock.bind(f"tcp://0.0.0.0:{PORT}")
    while True:
        job = sock.recv_pyobj()
        result = run_job(job)
        sock.send_pyobj(result)


if __name__ == "__main__":
    serve()
