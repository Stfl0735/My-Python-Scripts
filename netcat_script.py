import socket
import select
import sys
import os


#the function which moves data in both ways: socket -> screen and keyboard -> socket
def nc_io_loop(mysock):
    stdin_fd = sys.stdin.fileno()
    #becomes False after stdin reaches EOF (Ctrl+D or the end of a pipe)
    stdin_open = True

    while True:
        #we watch the socket always, stdin only while it is still open
        watch = [mysock]
        if stdin_open:
            watch.append(stdin_fd)

        #blocks until the socket or stdin has something to read
        ready , _ , _ = select.select(watch,[],[])

        #the other side sent something
        if mysock in ready:
            data = mysock.recv(4096)
            #empty data means the other side closed the connection, so we finish
            if not data:
                break
            #write the raw bytes to the screen, flush so it shows immediately
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        #the user typed something (or stdin was piped)
        if stdin_fd in ready:
            #os.read is used instead of sys.stdin.read because the buffered version can hide data from select
            data = os.read(stdin_fd,4096)
            #EOF on stdin: tell the other side we will not send more, but keep reading from the socket
            if not data:
                mysock.shutdown(socket.SHUT_WR)
                stdin_open = False
            else:
                #sendall because send() may send only a part of the data
                mysock.sendall(data)

#the function which connects to a host (client mode)
def nc_connect(host,port):
    mysock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        mysock.connect((host,port))
        nc_io_loop(mysock)
    except OSError as e:
        raise SystemExit(f"Connection Failed: {e.strerror}")
    finally:
        #close the socket even if an error happened
        mysock.close()

#the function which waits for one connection on a port (listen mode)
def  nc_listen(port, host="0.0.0.0"):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    #allows to reuse the port immediately after the program closes (no TIME_WAIT error)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((host, port))
        #only 1 connection is enough, like netcat
        server.listen(1)
        #blocks until someone connects
        conn, addr = server.accept()
    except OSError as e:
        raise SystemExit(f"listen failed: {e.strerror}")
    finally:
        #the listening socket is not needed after accept, only conn is used
        server.close()

    try:
        nc_io_loop(conn)
    finally:
        conn.close()


if __name__ == "__main__":
    #netcat.py -l PORT -> listen mode
    if len(sys.argv) == 3 and sys.argv[1] == "-l":
        nc_listen(int(sys.argv[2]))
    #netcat.py HOST PORT -> client mode
    elif len(sys.argv) == 3:
        nc_connect(sys.argv[1], int(sys.argv[2]))
    else:
        raise SystemExit("usage: netcat.py -l PORT | netcat.py HOST PORT")
