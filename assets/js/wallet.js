"use strict";
// AURELIA web wallet core (pure JS, runs entirely in the browser).
// Creates/restores BIP39 wallets with the EXACT same derivation as the C++ node:
//   mnemonic (24 words) -> PBKDF2-HMAC-SHA512 ("mnemonic", 2048) -> seed64
//   legacy account seed = seed64[0..32] -> Ed25519 (RFC 8032) -> AER address
// Ed25519 point math uses BigInt field arithmetic mod p=2^255-19 (same curve params
// as libsodium/our C++ node) so addresses and signatures are byte-identical.
// NO network calls. Keys never leave this page.
import { sha256 } from "./sha256.js";
import { sha512 } from "./sha512.js";
import { BIP39_WORDS } from "./bip39_words.js";

const te = new TextEncoder();
const hexOf = (bytes) => [...bytes].map(b=>b.toString(16).padStart(2,"0")).join("");
function bytesToHex(bytes){ return hexOf(bytes); }
function hexToBytes(hex){
  const out=new Uint8Array(hex.length/2);
  for(let i=0;i<out.length;i++) out[i]=parseInt(hex.substr(i*2,2),16);
  return out;
}
function concatBytes(...arrs){
  const n=arrs.reduce((s,a)=>s+a.length,0); const out=new Uint8Array(n); let o=0;
  for(const a of arrs){ out.set(a,o); o+=a.length; } return out;
}
// ---- HMAC-SHA512 / PBKDF2 (for BIP39 seed) ----
function hmacSha512(key, msg){
  let k=key;
  if(k.length>128) k=sha512(k);
  const kb=new Uint8Array(128); kb.set(k);
  const ipad=new Uint8Array(128), opad=new Uint8Array(128);
  for(let i=0;i<128;i++){ ipad[i]=kb[i]^0x36; opad[i]=kb[i]^0x5c; }
  return sha512(concatBytes(opad, sha512(concatBytes(ipad, msg))));
}
function pbkdf2Sha512(password, salt, iterations, dkLen){
  const out=new Uint8Array(dkLen); let done=0; let block=1;
  while(done<dkLen){
    const idx=new Uint8Array(4); idx[0]=(block>>>24)&255; idx[1]=(block>>>16)&255; idx[2]=(block>>>8)&255; idx[3]=block&255;
    let u=hmacSha512(password, concatBytes(salt, idx));
    const t=new Uint8Array(u);
    for(let i=1;i<iterations;i++){
      u=hmacSha512(password, u);
      for(let j=0;j<64;j++) t[j]^=u[j];
    }
    const take=Math.min(64, dkLen-done);
    out.set(t.subarray(0,take), done);
    done+=take; block++;
  }
  return out;
}
// ---- BIP39 encode/decode (24 words, 256-bit entropy; mirrors src/bip39.h exactly) ----
export function mnemonicToEntropy(mn){
  const ws=mn.trim().split(/\s+/).filter(Boolean);
  if(ws.length!==24) return null;
  const ent=new Uint8Array(32);
  let gotCs=0;
  for(let wi=0;wi<24;wi++){
    const idx=BIP39_WORDS.indexOf(ws[wi]);
    if(idx<0) return null;
    if(wi<23){
      const bitpos=wi*11;
      for(let b=0;b<11;b++){
        const p=bitpos+b;
        if(((idx>>(10-b))&1)) ent[p>>3]|=(1<<(7-(p&7)));
      }
    } else {
      gotCs=idx&0x0f;
      const tail7=(idx>>4)&0x7f;
      for(let b=0;b<7;b++){
        const p=249+b;
        ent[p>>3]&=~(1<<(7-(p&7)));
        if(((tail7>>(6-b))&1)) ent[p>>3]|=(1<<(7-(p&7)));
      }
    }
  }
  const wantCs=(sha256(ent)[0]>>4)&0x0f;
  return wantCs===gotCs ? ent : null;
}
export function entropyToMnemonic(ent){
  const cs=(sha256(ent)[0]>>4)&0x0f;
  const words=[];
  for(let wi=0;wi<23;wi++){
    let idx=0;
    for(let b=0;b<11;b++){ const p=wi*11+b; idx=(idx<<1)|((ent[p>>3]>>(7-(p&7)))&1); }
    words.push(BIP39_WORDS[idx]);
  }
  let idx=0;
  for(let p=249;p<256;p++) idx=(idx<<1)|((ent[p>>3]>>(7-(p&7)))&1);
  idx=(idx<<4)|cs;
  words.push(BIP39_WORDS[idx]);
  return words.join(" ");
}
export function mnemonicToSeed64(mn, passphrase=""){
  return pbkdf2Sha512(te.encode(mn), te.encode("mnemonic"+passphrase), 2048, 64);
}
// ---- Ed25519 over BigInt field (RFC 8032 parameters) ----
const P=(1n<<255n)-19n;
const L=(1n<<252n)+27742317777372353535851937790883648493n;
function mod(a,m){ const r=((a%m)+m)%m; return r; }
function inv(a){ // Fermat
  let e=P-2n, x=a, r=1n;
  while(e>0n){ if(e&1n) r=(r*x)%P; x=(x*x)%P; e>>=1n; }
  return r;
}
const D=mod(-121665n*inv(121666n), P);
// sqrt(-1) mod P, exact constant (verified: I^2 == -1 mod P, I < P).
const I=19681161376707505956807079304988542015446066515923890162744021073123829784752n;
function modPow(b,e){ let r=1n; b=mod(b,P); while(e>0n){ if(e&1n) r=(r*b)%P; b=(b*b)%P; e>>=1n; } return r; }
function xrecover(y){
  const xx=mod((y*y-1n)*inv(mod(D*y*y+1n,P)), P);
  let x=modPow(xx,(P+3n)/8n);
  if(mod((x*x-xx),P)!==0n) x=mod(x*I,P);
  if(x&1n) x=P-x;
  return x;
}
const By=mod(4n*inv(5n),P);
const Bx=xrecover(By);
const B=[Bx,By];
function edwards(Pt,Q){
  const [x1,y1]=Pt,[x2,y2]=Q;
  const t=mod(D*x1*x2*y1*y2,P);
  const x3=mod((x1*y2+x2*y1)*inv(mod(1n+t,P)),P);
  const y3=mod((y1*y2+x1*x2)*inv(mod(1n-t,P)),P);
  return [x3,y3];
}
function scalarmult(Pt,e){
  let Q=[0n,1n];
  let bits=[];
  let ee=e;
  while(ee>0n){ bits.push(Number(ee&1n)); ee>>=1n; }
  for(let i=bits.length-1;i>=0;i--){
    Q=edwards(Q,Q);
    if(bits[i]) Q=edwards(Q,Pt);
  }
  return Q;
}
function encodePoint(Pt){
  const [x,y]=Pt;
  const out=new Uint8Array(32);
  let v=y;
  for(let i=0;i<32;i++){ out[i]=Number(v&255n); v>>=8n; }
  if(x&1n) out[31]|=0x80;
  return out;
}
function clamp32(h){
  const a=new Uint8Array(h.subarray(0,32));
  a[0]&=248; a[31]&=63; a[31]|=64;
  return a;
}
function leInt(bytes){
  let v=0n;
  for(let i=bytes.length-1;i>=0;i--) v=(v<<8n)|BigInt(bytes[i]);
  return v;
}
function intToLE32(v){
  const out=new Uint8Array(32);
  let x=v;
  for(let i=0;i<32;i++){ out[i]=Number(x&255n); x>>=8n; }
  return out;
}
function scReduce64(bytes){ // reduce 64-byte LE integer mod L (bitwise, exact)
  let acc=0n;
  for(let i=bytes.length-1;i>=0;i--){
    acc=(acc<<8n)|BigInt(bytes[i]);
    acc%=L;
  }
  return acc;
}
export function ed25519KeypairFromSeed(seed32){
  const h=sha512(seed32);
  const a=clamp32(h);
  const pk=encodePoint(scalarmult(B, leInt(a)));
  const sk=concatBytes(seed32, pk); // libsodium layout: seed||pk
  return {pk, sk};
}
export function ed25519Sign(msg, sk64){
  const h=sha512(sk64.subarray(0,32));
  const a=clamp32(h);
  const prefix=h.subarray(32,64);
  const r=scReduce64(sha512(concatBytes(prefix, msg)));
  const R=encodePoint(scalarmult(B, r));
  const k=scReduce64(sha512(concatBytes(R, sk64.subarray(32,64), msg)));
  const S=mod(r + k*leInt(a), L);
  return concatBytes(R, intToLE32(S));
}
export function ed25519Verify(sig64, msg, pk32){
  // Full verify via point equality (cofactorless, same equation as C++ backend):
  // [S]B == R + [k]A where k=H(R,A,M) mod L.
  try{
    const Renc=sig64.subarray(0,32), S=leInt(sig64.subarray(32,64));
    if(S>=L) return false;
    const k=scReduce64(sha512(concatBytes(Renc, pk32, msg)));
    const SB=scalarmult(B,S);
    const A=decodePoint(pk32);
    const R=decodePoint(Renc);
    if(!A||!R) return false;
    const Rk=edwards(R, scalarmult(A,k));
    return encodePoint(SB).join(",")===encodePoint(Rk).join(",");
  }catch(e){ return false; }
}
function decodePoint(enc){
  const sign=(enc[31]>>7)&1;
  const yBytes=new Uint8Array(enc); yBytes[31]&=0x7f;
  const y=leInt(yBytes);
  if(y>=P) return null;
  const xx=mod((y*y-1n)*inv(mod(D*y*y+1n,P)),P);
  let x=modPow(xx,(P+3n)/8n);
  if(mod((x*x-xx),P)!==0n) x=mod(x*I,P);
  if(mod((x*x-xx),P)!==0n) return null;
  if(Number(x&1n)!==sign) x=P-x;
  return [x,y];
}
// ---- AER address (mirrors src/wallet.h exactly) ----
const B58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58encode(bytes){
  // big-integer base58 (bytes length <= 28 here), leading zero bytes -> '1'
  let tmp=Uint8Array.from(bytes); let len=tmp.length; let rev="";
  while(len>0){
    let rem=0;
    const next=new Uint8Array(len);
    for(let i=0;i<len;i++){
      const cur=rem*256+tmp[i];
      next[i]=Math.floor(cur/58); rem=cur%58;
    }
    rev+=B58[rem];
    tmp=next;
    let skip=0; while(skip<len&&tmp[skip]===0) skip++;
    tmp=tmp.subarray(skip); len=tmp.length;
  }
  let pad=0; while(pad<bytes.length&&bytes[pad]===0) pad++;
  return "1".repeat(pad)+rev.split("").reverse().join("");
}
export function addressFromPk(pk32){
  const digest=sha256(pk32);
  const payload=new Uint8Array(28);
  payload.set(digest.subarray(0,24),0);
  payload.set(sha256(digest.subarray(0,24)).subarray(0,4),24);
  return "AER"+b58encode(payload);
}
export function walletFromMnemonic(mn){
  const ent=mnemonicToEntropy(mn);
  if(!ent) return null;
  const seed64=mnemonicToSeed64(mn,"");
  const seed32=seed64.subarray(0,32);
  const {pk,sk}=ed25519KeypairFromSeed(seed32);
  return {seed32:Uint8Array.from(seed32), pk, sk, address:addressFromPk(pk)};
}
export function createWallet(){
  const ent=new Uint8Array(32);
  crypto.getRandomValues(ent); // OS CSPRNG in browser (not Math.random)
  const mn=entropyToMnemonic(ent);
  const w=walletFromMnemonic(mn);
  return {...w, mnemonic:mn};
}
export function signTransfer(wallet, to, amountMicro, feeMicro, nonce){
  const msg=te.encode("AER-TX2|"+wallet.address+"|"+to+"|"+amountMicro+"|"+feeMicro+"|"+nonce);
  const sig=ed25519Sign(msg, wallet.sk);
  return {
    from:wallet.address, pk_hex:bytesToHex(wallet.pk), to,
    amount:amountMicro, fee:feeMicro, nonce, sig_hex:bytesToHex(sig),
    canonical: wallet.address+"~"+bytesToHex(wallet.pk)+"~"+to+"~"+amountMicro+"~"+feeMicro+"~"+nonce+"~"+bytesToHex(sig),
  };
}
export function verifyTransferJson(tx){
  const msg=te.encode("AER-TX2|"+tx.from+"|"+tx.to+"|"+tx.amount+"|"+tx.fee+"|"+tx.nonce);
  const okPk=addressFromPk(hexToBytes(tx.pk_hex))===tx.from;
  const okSig=ed25519Verify(hexToBytes(tx.sig_hex), msg, hexToBytes(tx.pk_hex));
  return okPk&&okSig;
}
export { bytesToHex, hexToBytes };
