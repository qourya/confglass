import {readFileSync} from 'node:fs';
import {expect,test} from 'vitest';
import {initSync, share_links} from '../src/lib/wasm/npv.js';
import type {Links} from '../src/lib/codec';
import {exportCases} from './share-fixtures';

initSync({module:readFileSync('src/lib/wasm/npv_bg.wasm')});
const profiles = exportCases();
const from = (doc: unknown): Links => JSON.parse(share_links(Buffer.from(JSON.stringify(doc))));
const report = from({configs:profiles});
const uris=report.plain.split('\n');
const unpack=(s:string)=>Buffer.from(s,'base64url').toString();

test('all seven formats plus auxiliary protocols and both subscription encodings',()=>{
  expect(report.items.map(i=>i.errors)).toEqual(profiles.map(()=>[]));
  expect(uris.map(u=>u.split(':')[0])).toEqual(['vless','vmess','trojan','ss','ssr','hysteria2','tuic','socks','http','ssh','anytls','wireguard','vless']);
  expect(uris).toEqual(report.items.map(it=>it.uri));
  expect(report.encoded).toBe(Buffer.from(report.plain).toString('base64'));
  expect(uris.every(uri=>!/[\r\n ]/.test(uri))).toBe(true);
});

test('VLESS NPV wrapper, VMess, Trojan, REALITY and TLS preserve fields',()=>{
  const [v,m,t]=profiles;
  const vless=new URL(uris[0]);
  expect(vless.username).toBe(v.password);
  expect(Object.fromEntries(vless.searchParams)).toEqual({encryption:'none',security:'reality',sni:v.sni,pbk:v.publicKey,sid:v.shortId,fp:'chrome',flow:v.flow,type:'tcp'});
  expect(decodeURIComponent(vless.hash.slice(1))).toBe(v.name);
  expect(from({v2rayProfile:v}).plain).toBe(uris[0]);
  const doc=JSON.parse(unpack(uris[1].slice(8)));
  expect(doc).toEqual({v:'2',ps:m.name,add:m.server,port:'443',id:m.password,aid:'0',scy:'auto',net:'ws',type:'none',host:m.host,path:m.path,tls:'tls',sni:m.sni,alpn:'h2,http/1.1',fp:'chrome'});
  const trojan=new URL(uris[2]);
  expect(decodeURIComponent(trojan.username)).toBe(t.password);
  expect(Object.fromEntries(trojan.searchParams)).toEqual({security:'tls',sni:t.sni,type:'ws',host:t.host,path:t.path});
  expect(report.items[2].notes.join(' ')).toContain('Hiddify');
  const grpc=new URL(uris[12]);
  expect(grpc.hostname).toBe('[2001:db8::2]');
  expect(grpc.searchParams.get('serviceName')).toBe('grpc-test');
  expect(grpc.searchParams.get('authority')).toBe('grpc.invalid');
  expect(from({...profiles[12],server:'[2001:db8::2]'}).plain).toBe(uris[12]);
});

test('Shadowsocks SIP002 and SSR decode back to their components',()=>{
  const ss = new URL(uris[3]);
  expect(unpack(ss.username)).toBe('aes-256-gcm:'+profiles[3].password);
  const plugin = new URL(from({...profiles[3],plugin:'obfs-local',pluginOpts:'obfs=http;obfs-host=host.invalid'}).plain);
  expect(plugin.searchParams.get('plugin')).toBe('obfs-local;obfs=http;obfs-host=host.invalid');
  const ss2022 = new URL(from({...profiles[3],method:'2022-blake3-aes-128-gcm'}).plain);
  expect(decodeURIComponent(ss2022.password)).toBe(profiles[3].password);
  const [info,args]=unpack(uris[4].slice(6)).split('/?');
  const parts=info.split(':');
  expect(parts.slice(0,-1)).toEqual(['demo.invalid','443','auth_sha1_v4','aes-256-cfb','http_simple']);
  expect(unpack(parts.at(-1)!)).toBe(profiles[4].password);
  const params=new URLSearchParams(args);
  expect(unpack(params.get('protoparam')!)).toBe('a&b');
  expect(unpack(params.get('remarks')!)).toBe(profiles[4].name);
});

test('Hysteria2 and TUIC support authentication and protocol-specific options',()=>{
  const hy=new URL(uris[5]);
  expect(decodeURIComponent(hy.username)).toBe(profiles[5].password);
  expect(Object.fromEntries(hy.searchParams)).toEqual({sni:'sni.invalid',obfs:'salamander','obfs-password':'x? +',insecure:'0'});
  const tuic=new URL(uris[6]);
  expect(tuic.username).toBe(profiles[6].uuid);
  expect(decodeURIComponent(tuic.password)).toBe(profiles[6].password);
  expect(Object.fromEntries(tuic.searchParams)).toEqual({sni:'sni.invalid',alpn:'h3',congestion_control:'bbr',udp_relay_mode:'native'});
});

test('unknown settings, malformed addresses, collisions and unsupported protocols never silently downgrade',()=>{
  const invalid=[{routing:{rules:[1]}},{server:'user@host.invalid'},{server:'host.invalid\n'},{serverPort:'0'},
    {serverPort:65536},{serverPort:true},{server:'[::1]:443'},{server:'::xyz'},{password:'bad'},
    {publicKey:null},{uuid:'conflicting'},{protocol:'trojan'},{network:'future'},{configType:999},
    {path:42},{sni:42},{tls:false},{configType:1,security:'reality'}];
  const result=from({configs:[profiles[0],...invalid.map(fields=>({...profiles[0],...fields}))],dns:['unused']});
  expect(result.omitted).toEqual(['dns']);
  expect(result.plain).toBe(uris[0]);
  expect(result.items.slice(1).every(i=>i.uri===null && i.errors.length>0)).toBe(true);
  expect(result.items[1].errors.join(' ')).toContain('routing');
  expect(()=>from({configs:[{appKey:{}}]})).toThrow('Format');
  expect(()=>share_links(Buffer.from('NPVS\x05'))).toThrow();
});

test('standard Xray outbound translation reports unsupported nested fields',()=>{
  const base=profiles[0];
  const outbound = {tag:base.name,protocol:'vless',
    settings:{vnext:[{address:base.server,port:443,users:[{id:base.password,encryption:'none',flow:base.flow}]}]},
    streamSettings:{network:'tcp',security:'reality',realitySettings:{
      serverName:base.sni,publicKey:base.publicKey,shortId:base.shortId,fingerprint:'chrome'
    }}};
  expect(from({outbounds:[outbound]}).plain).toBe(uris[0]);
  const extra={...outbound,streamSettings:{...outbound.streamSettings,customTls:{}}};
  expect(from({outbounds:[extra]}).items[0].errors.join()).toContain('streamSettings.customTls');
  expect(from({outbounds:[outbound,outbound]}).plain).toBe('');
});

test('no cross-profile or inactive transport merging, numeric host aliases or malformed keys',()=>{
  const bad=[
    {sshProfile:{server:'s.invalid',port:22,username:'alice'},v2rayProfile:{password:'example'}},
    {v2rayProfile:{...profiles[2],password:undefined},password:'elsewhere'},
    {outbounds:[profiles[0]],server:'another.invalid'},
    {...profiles[0],server:'0xc0000201'}, {...profiles[0],server:'127.0x1'},
    {...profiles[0],publicKey:'bad'}, {...profiles[0],shortId:'abc'}, {...profiles[0],shortId:'xy'},
    {...profiles[11],privateKey:'bad'},
    {protocol:'vless',settings:{vnext:[{address:'demo.invalid',port:443,users:[{id:profiles[0].password}]}]},
      streamSettings:{network:'grpc',wsSettings:{host:'test.invalid',path:'wrong'}}}
  ];
  const result=from({configs:bad});
  expect(result.plain).toBe('');
  expect(result.items.every(i=>i.errors.length)).toBe(true);
});

test('SSR profile protocol inside a wrapper describes SSR authentication',()=>{
  const {protocol,ssrProtocol,...rest}=profiles[4];
  expect(protocol).toBe('ssr');
  expect(from({ssrProfile:{...rest,protocol:ssrProtocol}}).plain).toBe(uris[4]);
});
