"""Create a distinct W2 source variant. Never edit the frozen base tree."""
import argparse, hashlib, json, shutil
from pathlib import Path

p=argparse.ArgumentParser();p.add_argument('--base',required=True);p.add_argument('--output',required=True)
a=p.parse_args();base=Path(a.base).resolve();out=Path(a.output).resolve();overlay=Path(__file__).parent/'overlay'
if out.exists() or base==out or base in out.parents: raise SystemExit('fresh separate output required')
for f in base.rglob('*'):
    if f.is_file() and (f.suffix.lower() in ('.key','.pem','.pfx') or f.name=='.env' or 'secrets' in f.parts): raise SystemExit('secret-pattern file: refuse copy')
shutil.copytree(base,out)
changes=[]
def patch(name,old,new):
    f=out/name;t=f.read_text(encoding='utf-8');
    if t.count(old)!=1: raise RuntimeError('exact anchor count failed: '+name)
    with f.open('w',encoding='utf-8',newline='') as w: w.write(t.replace(old,new))
    changes.append(name)
patch('proxy/tun/handler.go','"github.com/xtls/xray-core/common/protocol"','"github.com/xtls/xray-core/common/protocol"\n "github.com/xtls/xray-core/common/devourw2"')
patch('proxy/tun/handler.go','if err := t.dispatcher.DispatchLink(ctx, destination, link); err != nil {','if runtime := devourw2.FromContext(t.ctx); runtime != nil {\n if err := runtime.Dispatch(ctx,destination,link,func(){_ = conn.Close()},t.dispatcher.DispatchLink); err != nil { errors.LogError(ctx,err) }; return\n }\n if err := t.dispatcher.DispatchLink(ctx, destination, link); err != nil {')
patch('proxy/tun/stack_gvisor.go','"github.com/xtls/xray-core/common/net"','"github.com/xtls/xray-core/common/net"\n "github.com/xtls/xray-core/common/devourw2"')
patch('proxy/tun/stack_gvisor.go','newUdpConnectionHandler(t.handler.HandleConnection, t.writeRawUDPPacket)','newScopedUdpConnectionHandler(t.handler.HandleConnection, t.writeRawUDPPacket, devourw2.FromContext(t.handler.ctx)!=nil)')
patch('proxy/tun/udp_fullcone.go','udpConns map[net.Destination]*udpConn','udpConns map[udpFlowKey]*udpConn\n scoped bool')
patch('proxy/tun/udp_fullcone.go','handler := &udpConnectionHandler{','return newScopedUdpConnectionHandler(handleConnection,writePacket,false)\n}\n\ntype udpFlowKey struct {src,dst net.Destination}\nfunc newScopedUdpConnectionHandler(handleConnection func(net.Conn,net.Destination),writePacket func([]byte,net.Destination,net.Destination)error,scoped bool)*udpConnectionHandler {\n handler := &udpConnectionHandler{\n scoped: scoped,')
patch('proxy/tun/udp_fullcone.go','make(map[net.Destination]*udpConn)','make(map[udpFlowKey]*udpConn)')
patch('proxy/tun/udp_fullcone.go','conn, found := u.udpConns[src]\n\tif !found','key:=udpFlowKey{src:src};if u.scoped {key.dst=dst}\n conn, found := u.udpConns[key]\n if !found')
patch('proxy/tun/udp_fullcone.go','&udpConn{handler: u, egress: egress, src: src, dst: dst}','&udpConn{handler: u, egress: egress, src: src, dst: dst,key:key,done:make(chan struct{})}')
patch('proxy/tun/udp_fullcone.go','u.udpConns[src] = conn','u.udpConns[key] = conn')
patch('proxy/tun/udp_fullcone.go','case conn.egress <- data:','case <-conn.done:\n case conn.egress <- data:')
patch('proxy/tun/udp_fullcone.go','connectionFinished(src net.Destination)','connectionFinished(key udpFlowKey, expected *udpConn)')
# One remaining lookup is in connectionFinished.
patch('proxy/tun/udp_fullcone.go','conn, found := u.udpConns[src]','conn, found := u.udpConns[key]')
patch('proxy/tun/udp_fullcone.go','if found {','if found && conn == expected {')
patch('proxy/tun/udp_fullcone.go','delete(u.udpConns, src)\n\t\tclose(conn.egress)','delete(u.udpConns, key)\n close(conn.done)')
patch('proxy/tun/udp_fullcone.go','egress chan []byte','egress chan []byte\n done chan struct{}\n key udpFlowKey')
patch('proxy/tun/udp_fullcone.go','data, ok := <-c.egress\n\tif !ok {\n\t\treturn 0, io.EOF\n\t}','var data []byte\n select {case <-c.done: return 0,io.EOF;case data=<-c.egress:}')
patch('proxy/tun/udp_fullcone.go','c.handler.connectionFinished(c.src)','c.handler.connectionFinished(c.key, c)')
patch('proxy/tun/udp_fullcone.go','dst = *b.UDP','if c.handler.scoped && *b.UDP!=c.dst {continue}\n dst = *b.UDP')
patch('proxy/tun/udp_fullcone.go','func (c *udpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {','func (c *udpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {\n defer buf.ReleaseMulti(mb)')
patch('proxy/tun/udp_fullcone.go','func (c *udpConn) Write(p []byte) (int, error) {','func (c *udpConn) Write(p []byte) (int, error) {\n select {case <-c.done: return 0,io.EOF;default:}')
patch('proxy/tun/udp_fullcone.go','defer buf.ReleaseMulti(mb)','defer buf.ReleaseMulti(mb)\n select {case <-c.done: return io.EOF;default:}')
for f in overlay.rglob('*.go'):
    dst=out/f.relative_to(overlay);dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,dst);changes.append(str(f.relative_to(overlay)).replace('\\','/'))
receipt={'schema':1,'variant':'devour_w2_split','base':str(base),'source':str(out),'nativeCapability':False,'changed':sorted(set(changes))}
receipt_path=out.parent/(out.name+'-prepared.json')
if receipt_path.exists(): raise RuntimeError('exclusive preparation evidence exists')
receipt_path.write_text(json.dumps(receipt,indent=2),encoding='utf-8')
print('Separate W2 source prepared; changed files='+str(len(set(changes))))
