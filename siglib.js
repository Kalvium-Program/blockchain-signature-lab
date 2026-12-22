function bi(u8){return BigInt('0x'+(hx(u8)||'0'))}
function b32(n){return fromHex(n.toString(16).padStart(64,'0'))}
function modn(a){const r=a%EC.N;return r<0n?r+EC.N:r}
function invn(a){let [lm,hm,lo,hi]=[1n,0n,modn(a),EC.N];while(lo>1n){const q=hi/lo;[lm,hm]=[hm-lm*q,lm];[lo,hi]=[hi-lo*q,lo];}return modn(lm)}
function pmulP(k,P){let r=null;while(k>0n){if(k&1n)r=padd(r,P);P=padd(P,P);k>>=1n;}return r}
function hmac(key,msg){const B=64;if(key.length>B)key=shaBytes(key);const k=new Uint8Array(B);k.set(key);const ip=k.map(x=>x^0x36),op=k.map(x=>x^0x5c);return shaBytes(new Uint8Array([...op,...shaBytes(new Uint8Array([...ip,...msg]))]))}
function zOf(msg){return bi(shaBytes(new TextEncoder().encode(msg)))}
function nonce(d,z){const x=b32(d),h=b32(z%EC.N);let V=new Uint8Array(32).fill(1),K=new Uint8Array(32);
K=hmac(K,new Uint8Array([...V,0,...x,...h]));V=hmac(K,V);K=hmac(K,new Uint8Array([...V,1,...x,...h]));V=hmac(K,V);
for(;;){V=hmac(K,V);const k=bi(V);if(k>=1n&&k<EC.N)return k;K=hmac(K,new Uint8Array([...V,0]));V=hmac(K,V);}}
function ecSign(dHex,msg){const d=BigInt('0x'+dHex),z=zOf(msg),k=nonce(d,z),r=modn(pmul(k)[0]);let s=modn(invn(k)*(z+r*d));if(s>EC.N/2n)s=EC.N-s;return r.toString(16).padStart(64,'0')+s.toString(16).padStart(64,'0')}
function decompress(pubHex){const x=BigInt('0x'+pubHex.slice(2)),y2=modp(x*x*x+7n);let y=1n,b=y2,e=(EC.P+1n)/4n;while(e>0n){if(e&1n)y=modp(y*b);b=modp(b*b);e>>=1n;}if(modp(y*y)!==y2)return null;if((y&1n)!==BigInt(parseInt(pubHex.slice(0,2),16)&1))y=EC.P-y;return[x,y]}
function ecVerify(pubHex,msg,sigHex){if(!/^0[23][0-9a-f]{64}$/.test(pubHex)||!/^[0-9a-f]{128}$/.test(sigHex))return false;const Q=decompress(pubHex);if(!Q)return false;
const r=BigInt('0x'+sigHex.slice(0,64)),s=BigInt('0x'+sigHex.slice(64));if(r<1n||r>=EC.N||s<1n||s>=EC.N)return false;
const w=invn(s),z=zOf(msg),P=padd(pmul(modn(z*w)),pmulP(modn(r*w),Q));return!!P&&modn(P[0])===r}
