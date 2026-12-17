import socket

#timeout values in milliseconds, the index is chosen with tout_val (0 is the slowest and most reliable, 5 is the fastest)
TOUT_MS = [300,100,50,20,10,5]


#the function which scans the ports with a full TCP connect (3-way handshake), it does not need root
def tcp_connect_scanner(hostaddr, ports, tout_val=3):
        #ms to seconds, because settimeout wants seconds
        timeout = TOUT_MS[tout_val]/1000
        results = {}
        for port in ports:
            #a new socket for every port, because a socket can't be reused after a failed connect
            mysock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            mysock.settimeout(timeout)
            try:
                #connect succeeded so the handshake finished, the port is open
                mysock.connect((hostaddr,port))
                results[port] = "open" 
            #no answer in time, probably a firewall dropped the packet
            except TimeoutError:
                 results[port] = "filtered"
            #the host answered with RST, so nothing listens on the port
            except ConnectionRefusedError:
                 results[port] = "closed"
            #other network errors (unreachable network etc.), the reason is written in the result
            except OSError as o:
                 results[port] = f"error ({o.strerror})"
            finally:     
                 #close the socket whatever happened
                 mysock.close()
            print(f"{port}:{results[port]}")
        return results
        
                  
#the function which creates a list of ports from minval to maxval, both included
def list_creator(minval=1,maxval=65535):
    mylist = [x for x in range(minval,maxval + 1)]
    return mylist
          
            

def main():
    #scans the ports 20-38 on localhost with the timeout index 4 (10 ms)
    tcp_connect_scanner("127.0.0.1",list_creator(20,38),4)             
     
if __name__ == "__main__":
    main()
