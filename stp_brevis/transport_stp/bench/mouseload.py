# mouseload.py OCTET SECONDS PERIOD_MS: synthetic pointer wiggle over telnet (desktop redraw load)
import socket,sys,time
H='192.168.1.'+sys.argv[1]; end=time.time()+float(sys.argv[2]); per=float(sys.argv[3])/1000
s=socket.create_connection((H,23),5); s.settimeout(0.01); time.sleep(1.5); n=0
while time.time()<end:
    s.sendall(('mouse %d 0\r\n'%(40 if n&1 else -40)).encode()); n+=1
    try:
        while s.recv(65536): pass
    except Exception: pass
    time.sleep(per)
s.sendall(b'exit\r\n'); print('mouse moves',n)
