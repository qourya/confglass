// Synthetic reserved endpoints only. All credentials are generated at test time.
import { randomBytes, randomUUID } from 'node:crypto';
export function exportCases() {
  const id=randomUUID(), pass='کد @:/+?%#&=' + randomBytes(7).toString('hex');
  const publicKey=randomBytes(32).toString('base64url');
  const base={server:'demo.invalid',serverPort:'443',name:'تهران 🌱 + #1'};
  return [
    {...base,configType:5,password:id,method:'none',security:'reality',sni:'sni.invalid',
      publicKey,shortId:'abcd',fingerPrint:'chrome',network:'tcp',flow:'xtls-rprx-vision'},
    {...base,configType:1,password:id,method:'auto',alterId:0,network:'ws',path:'/vm?a=1',host:'ws.invalid',security:'tls',sni:'sni.invalid',alpn:['h2','http/1.1'],fingerprint:'chrome'},
    {...base,configType:6,password:pass,security:'tls',sni:'sni.invalid',network:'ws',host:'ws.invalid',path:'/test/سلام?a=b&n=+ #'},
    {...base,configType:3,password:pass,method:'aes-256-gcm'},
    {...base,protocol:'ssr',password:pass,method:'aes-256-cfb',ssrProtocol:'auth_sha1_v4',obfs:'http_simple',obfsParam:'host.invalid',protocolParam:'a&b'},
    {...base,protocol:'hysteria2',password:pass,sni:'sni.invalid',obfs:'salamander',obfsPassword:'x? +',insecure:false},
    {...base,protocol:'tuic',uuid:id,password:pass,sni:'sni.invalid',alpn:'h3',congestionControl:'bbr',udpRelayMode:'native'},
    {...base,protocol:'socks',username:'alice',password:pass},
    {...base,protocol:'http',username:'alice',password:pass},
    {...base,protocol:'ssh',username:'alice',password:pass},
    {...base,protocol:'anytls',password:pass,sni:'sni.invalid'},
    {...base,protocol:'wireguard',publicKey:randomBytes(32).toString('base64'),privateKey:randomBytes(32).toString('base64'),localAddress:'192.0.2.3/32',mtu:1280},
    {...base,configType:5,password:id,server:'2001:db8::2',security:'tls',sni:'sni.invalid',network:'grpc',serviceName:'grpc-test',authority:'grpc.invalid',mode:'gun'}
  ] as const;
}
