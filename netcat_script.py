import socket
import select
import sys
import os


def nc_io_loop(mysock):
    stdin_fd = sys.stdin.fileno()
    stdin_open = True

    while True:
        watch = [mysock]
        if stdin_open:
            watch.append(stdin_fd)


        ready , _ , _ = select.select(watch,[],[])

        if mysock in ready:
            data = mysock.recv(4096)
            if not data:
                break
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        if stdin_fd in ready:
            data = os.read(stdin_fd,4096)
            if not data:
                mysock.shutdown(socket.SHUT_WR)
                stdin_open = False
            else:
                mysock.sendall(data)

def nc_connect(host,port):
    mysock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        mysock.connect((host,port))
        nc_io_loop(mysock)
    except OSError as e:
        raise SystemExit(f"Connection Failed: {e.strerror}")
    finally:
        mysock.close()
def  nc_listen(port, host="0.0.0.0"):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((host, port))
        server.listen(1)
        conn, addr = server.accept()
    except OSError as e:
        raise SystemExit(f"listen failed: {e.strerror}")
    finally:
        server.close()

    try:
        nc_io_loop(conn)
    finally:
        conn.close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "-l":
        nc_listen(int(sys.argv[2]))
    elif len(sys.argv) == 3:
        nc_connect(sys.argv[1], int(sys.argv[2]))
    else:
        raise SystemExit("usage: netcat.py -l PORT | netcat.py HOST PORT")