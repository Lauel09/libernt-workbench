import sys,struct
def secs(p):
    b=open(p,'rb').read(); pe=struct.unpack_from('<I',b,0x3c)[0]
    n=struct.unpack_from('<H',b,pe+6)[0]; opt=struct.unpack_from('<H',b,pe+20)[0]
    o=pe+24+opt; r={}
    for i in range(n):
        name=b[o:o+8].rstrip(b'\0').decode(); vs,va,rs,ro=struct.unpack_from('<IIII',b,o+8)
        r[name]=(va,b[ro:ro+min(vs,rs)]); o+=40
    return r
a=secs(sys.argv[1]); c=secs(sys.argv[2])
for k in a:
    if k not in c: print(k,'missing'); continue
    va,x=a[k]; vb,y=c[k]
    if va!=vb: print(k,'va differs',hex(va),hex(vb))
    n=min(len(x),len(y)); i=next((i for i in range(n) if x[i]!=y[i]),None)
    print(k,hex(va),len(x),len(y),'first diff rva',hex(va+i) if i is not None else None)
