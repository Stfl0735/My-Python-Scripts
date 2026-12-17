from queue import Queue
import select
import struct
import socket
import random
import time

"""the function which creates the pseudo header needed by checksum calculation according to RFC 9293"""
def pseudo_header(srcip,destip):
    HEADERLENGTH = 20 # I used a idealised header where no data send by packets.
    PROTOCOLCODE = 6 # The protocol code which represents the TCP protocol
    zero = 0 #the zero field in the RFC 9293 document
    #text to network byte ordered binary
    packed_dest_IP = socket.inet_aton(destip)
    packed_src_IP = socket.inet_aton(srcip)
    #packing all the stuff in a package with help of struct library and I used turkish characters to distinguish it from autocomplete at writing. 
    psödö = struct.pack('!4s4sBBH',packed_src_IP,packed_dest_IP,zero,PROTOCOLCODE,HEADERLENGTH)

    return psödö

#this function selects the scan types which are bit patterns such goes that:
#CWR-ECE-UGR-ACK-PSH-RST-SYN-FIN
def mode_selector(mode): 
    scan_type = b''
    if (mode == "-sS" or mode == "SYN"):
        scan_type = b'00000010'
        return scan_type
    elif (mode == "-sA" or mode == "ACK"):
        scan_type = b'00010000'
        return scan_type
    elif (mode == "-sF" or mode == "FIN"):
        scan_type = b'00000001'
        return scan_type
    elif (mode == "-sX" or mode=="XMAS"):
        scan_type = b'00101001'
        return scan_type
    elif(mode == "-sM" or mode=="MAIMON"):
        scan_type =  b'00010001'
        return scan_type
    else:
        return scan_type    


#the function creates the tcp header
def hcreate(sport,dport,mode,srcip,destip):
        psodo_header = pseudo_header(srcip,destip)
        flags = mode_selector(mode)
        ACKMASK = 16
        #assigns the sequence value randomly
        seq_value = random.randint(0,0xFFFFFFFF)
        try:
            flag_value = int(flags,2)
        except ValueError:
            return
        #checks the ack flag set or not if set ack value is random chosen else assigned as zero    
        if flag_value & ACKMASK:
            ack_value = random.randint(0, 0xFFFFFFFF)
        else:
            ack_value = 0
        #number of the 32 bit words in the tcp header. I have no data and options words so it assigned to 5.    
        OFFSET = 5
        #RSRVD area in the RFC 9293
        reserved = 0000
        #OFFSET + reserved + flag_value + window area is 32 bits the first 16 bit is placed.
        bit16_area = (OFFSET << 12) | reserved << 8 | flag_value
        #the false header which has a 0 as a filler for checksum value according to RFC 9293.
        false_header = struct.pack('!HHIIHHHH',sport,dport,seq_value,ack_value,bit16_area,8192,0,0)
        #For calculating true checksum value we need to sum false_header and pseudo_header.
        data = false_header + psodo_header
        true_checksum = checksum(data)
        #we created our tcp header manually
        header = struct.pack('!HHIIHHHH',sport,dport,seq_value,ack_value,bit16_area,8192,true_checksum,0)
        return header

#the function which calculates the checksum
def checksum(data):
    #checking the bit number odd or even if it is odd add a zero bit for make it even.
    data_len = len(data)
    if (data_len % 2 !=0):
        data += b'\x00'
    data_len = len(data)
    i = 0
    #calculating the total value where it used to calculate the checksum
    total = 0
    while (i < data_len):
        total += struct.unpack("!H",data[i:i+2])[0]
        i+=2
    #calculation of checksum according to RFC 9293     
    total = (total >> 16) + (total & 0xFFFF)
    total = (total >> 16) + (total & 0xFFFF)
    total = ~total & 0xFFFF
    return total
    
#the function which creates the IP header (RFC 791) by hand. Since IP_HDRINCL is used the kernel will not add it
def iphdr(source_ip,dest_ip,tcp_header_length):
    IPVERSION = 4
    #header length in 32 bit words, 5*4 = 20 bytes (no options)
    IHL = 5
     #type of service, not used
    TOS = 0
    #how many routers the packet can pass
    TTL = 128
    #the upper layer protocol which is TCP
    IPPROTOCOL = 6
    #ip header + tcp header, there is no data
    total_length = (IHL * 4) + tcp_header_length
    identification = random.randint(0,0xFFFF)
     #version takes the upper 4 bit, ihl takes the lower 4 bit so they fit in one byte
    version_ihl = (IPVERSION << 4) | IHL
     #text to network byte ordered binary
    srcip = socket.inet_aton(source_ip)
    destip = socket.inet_aton(dest_ip)
    FLAGS = 2 #reserved = 0 DF(Don't Fragment) = 1 MF = 0
    FRAGMENT_OFFSET = 0
    #3 bit flags + 13 bit fragment offset = 16 bit
    flag_n_fragment = (FLAGS << 13) | FRAGMENT_OFFSET
    #first pack with the checksum field = 0, because the checksum is calculated like TCP header
    psodo_iphdr = struct.pack('!BBHHHBBH4s4s',version_ihl,TOS,total_length,identification, flag_n_fragment, TTL, IPPROTOCOL, 0, srcip, destip)
    #ip checksum covers only the ip header
    true_checksum = checksum(psodo_iphdr)
    #we calculated our ip header manually
    final_iphdr = struct.pack('!BBHHHBBH4s4s', version_ihl, TOS, total_length, identification, flag_n_fragment, TTL, IPPROTOCOL, true_checksum, srcip, destip)
    return final_iphdr
    
    
#the function which sends one raw packet to one port
def send_packet(sport,dport,mode,srcip,destip):
        tcp_head = hcreate(sport,dport,mode,srcip,destip)
        #hcreate returns None when the mode is not in mode_selector
        if tcp_head is None:
            raise SystemExit("Error: There is no header detected.That means selected scan mode is not included in scanner.")
        #ip header + tcp header
        full_packet =   iphdr(srcip,destip,len(tcp_head))  + tcp_head
        soket = None

        try:
            #raw socket, we write the ip header ourselves so IP_HDRINCL is set to 1
            soket = socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)
            soket.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)
            #port means nothing for raw sockets, it only fixes the destination ip
            soket.connect((destip,0))
            soket.send(full_packet)            

        #raw socket needs root
        except PermissionError:
            print("Non-super user detected please use sudo when you use scan modes that required raw socket.")    
            raise SystemExit(1)
        except  ConnectionError:
            print("A connection issue happened.")
            raise SystemExit(1)
        #close the socket even if an error happened
        finally:
            if soket is not None:
                soket.close()

#the function which reads the ip packet we got and takes the tcp flags from it
def parse_response(raw_data, expected_sport):
    #smaller than a minimum ip header, so it is invalid
    if len(raw_data) < 20:
        return None
    #lower 4 bit is ihl, multiply by 4 to get the ip header size in bytes
    ihl = (raw_data[0] & 0x0F) * 4
    #there must be a full tcp header after the ip header
    if len(raw_data) < ihl + 20:
        return None
    #skip the ip header, take the tcp header
    tcp_header = raw_data[ihl:ihl + 20]
    tcp_sport, tcp_dport, seq, ack, offset_flags, window, chksum, urg = struct.unpack('!HHIIHHHH', tcp_header)
    #the answer must come to our source port, otherwise it is someone else's traffic
    if tcp_dport != expected_sport:   
        return None
    #lower 6 bit = URG ACK PSH RST SYN FIN
    flags = offset_flags & 0x3F
    #tcp_sport is the port we scanned (it is the source port of the answer)
    return tcp_sport, {              
        'SYN': bool(flags & 0x02),
        'ACK': bool(flags & 0x10),
        'RST': bool(flags & 0x04),
        'FIN': bool(flags & 0x01),
    }


#the function which collects all the answers, returns a dict like port -> flags
def collect_responses(recv_sock, destip, sport, expected_ports, timeout=2.0):
    responses = {}                    
    #the moment we stop waiting
    end_time = time.time() + timeout
    #if every port answered, no need to wait more
    while len(responses) < len(expected_ports):
        remaining = end_time - time.time()
        #time is over
        if remaining <= 0:
            break
        #wait until data comes or timeout
        ready = select.select([recv_sock], [], [], remaining)
        #timeout, the ports without an answer will be counted as no response
        if not ready[0]:
            break
        raw_data, addr = recv_sock.recvfrom(65535)
        #ignore packets from other hosts
        if addr[0] != destip:
            continue
        parsed = parse_response(raw_data, sport)
        #not for our scan or a broken packet
        if parsed is None:
            continue
        port, flags = parsed
        #only the ports we scan, and only the first answer of each port
        if port in expected_ports and port not in responses:
            responses[port] = flags
    return responses

#the function which decides the port state from the scan mode and the answer, it follows nmap's logic
def classify_result(mode, response):
    SHORT_TO_LONG = {"-sS": "SYN", "-sA": "ACK", "-sF": "FIN", "-sX": "XMAS", "-sM": "MAIMON"}
    #"-sS" and "SYN" become the same thing
    mode = SHORT_TO_LONG.get(mode, mode).upper()

    #no answer at all
    if response is None:
        #silence in SYN/ACK scan probably means a firewall dropped it
        if mode in ("SYN", "ACK"):
            return "filtered"
        #in FIN/XMAS/MAIMON an open port is silent too, so we can't tell
        return "open|filtered"        

    rst = response['RST']
    syn_ack = response['SYN'] and response['ACK']

    if mode == "SYN":
        #SYN/ACK means the port is listening
        if syn_ack:
            return "open"
        #RST means closed
        if rst:
            return "closed"

    elif mode == "ACK":
        #ACK scan can't say open or closed, it only says there is no filter
        if rst:
            return "unfiltered"       

    #FIN, XMAS, MAIMON
    else:                             
        #a closed port answers with RST (RFC 793 behaviour)
        if rst:
            return "closed"

    #some flag combination we did not expect
    return "unexpected"

#the main scan function. It opens the listener, sends the packets, then collects the answers
def scan_loop(ports, mode, srcip, destip, sport=40000, timeout=2.0):
    #the listener is opened BEFORE sending so we don't miss the fast answers
    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    #keeps the sending order of the ports, so the results are printed in the same order
    order = Queue()                  
    try:
        for dport in ports:           
            send_packet(sport, dport, mode, srcip, destip)
            order.put(dport)
        responses = collect_responses(recv_sock, destip, sport, set(ports), timeout)
    finally:
        #close the listener even if an error happened
        recv_sock.close()

    results = {}
    while not order.empty():
        port = order.get()
        #get() gives None if the port did not answer
        results[port] = classify_result(mode, responses.get(port))
        print(f"{port}/tcp\t{results[port]}")
    return results


if __name__ == "__main__":
    import os
    #raw socket needs root
    if os.geteuid() != 0:
        raise SystemExit("Please open it with Super User.")
    #tries every mode on localhost, "-sZ" does not exist so it tests the error path
    for m in ("-sS", "-sA", "-sF", "-sX", "-sM","-sZ"):
        print(f"--- {m} ---")
        scan_loop([22, 80, 443, 8080], m, "127.0.0.1", "127.0.0.1")
