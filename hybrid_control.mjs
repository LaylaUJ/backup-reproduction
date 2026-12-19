import * as pgp from './upstream/dist/node/openpgp.mjs';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,readdirSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
const H=b=>createHash('sha256').update(b).digest('hex');
const legacy={aeadProtect:false,preferredSymmetricAlgorithm:pgp.enums.symmetric.aes256};
const cfg2={...legacy,aeadProtect:true};
const rsa=await pgp.generateKey({type:'rsa',rsaBits:2048,userIDs:[{name:'Disposable RSA'}],format:'object',config:legacy});
const cert=await pgp.generateKey({type:'curve25519',userIDs:[{name:'Disposable hybrid'}],subkeys:[{type:'pqc'}],format:'object',config:{...cfg2,v6Keys:true}});
const target=await cert.publicKey.getEncryptionKey();assert.equal(target.keyPacket.algorithm,35);
const vkey=await pgp.readPrivateKey({armoredKey:readFileSync('./rfc9980/a2-secret.asc','utf8')});
for(const suffix of [1,2]){
 const message=await pgp.readMessage({armoredMessage:readFileSync('./rfc9980/a2-seipd'+suffix+'.asc','utf8')});
 const x=await pgp.decrypt({message,decryptionKeys:vkey,format:'binary'});
 assert.equal(H(x.data),'41920b348e0c6ff2ef9b7e3ee9308726aa5250fa717883e073ff6a936a9325a4');
}
function split(b) {
 assert.equal(b[0],0xc1);
 let n=b[1], h=2;if(n===255){n=Buffer.from(b).readUInt32BE(2);h=6;}else if(n>=192&&n<=223){n=((n-192)<<8)+b[2]+192;h=3;}else assert(n<192);
 assert.equal(b[h+n]&63,18);
 let t=h+n+1, lenByte=b[t]; let data=t+(lenByte===255?5:lenByte>=192&&lenByte<=223?2:1);
 return {bulk:b.slice(h+n),pkeskVersion:b[h],algorithm:b[h]===3?b[h+9]:b[h+2+b[h+1]],seipdVersion:b[data]};
}
async function dec(b,key){return Buffer.from((await pgp.decrypt({message:await pgp.readMessage({binaryMessage:b}),decryptionKeys:key,format:'binary'})).data);}
const source=process.argv[2]; assert(source);
const outDir=process.argv[3]; assert(outDir);
const fns=readdirSync(source).sort();assert(fns.length);
const rows=[];
for(const file of fns){
 const bytes=readFileSync(join(source,file));
 const make=async (pub,config)=>pgp.encrypt({message:await pgp.createMessage({binary:bytes}),encryptionKeys:pub,format:'binary',config});
 const enc=await make(rsa.publicKey,legacy);
 const old=split(enc);assert.deepEqual([old.pkeskVersion,old.algorithm,old.seipdVersion],[3,1,1]);assert.deepEqual(await dec(enc,rsa.privateKey),bytes);
 const [session]=await pgp.decryptSessionKeys({message:await pgp.readMessage({binaryMessage:enc}),decryptionKeys:rsa.privateKey});
 const replacement=await pgp.encryptSessionKey({data:session.data,algorithm:session.algorithm,encryptionKeys:cert.publicKey,format:'binary'});
 const rew=Buffer.concat([replacement,old.bulk]);const after=split(rew);assert.deepEqual([after.pkeskVersion,after.algorithm,after.seipdVersion],[3,35,1]);
 const rebuilt=await make(cert.publicKey,cfg2);const fresh=split(rebuilt);assert.deepEqual([fresh.pkeskVersion,fresh.algorithm,fresh.seipdVersion],[6,35,2]);
 const [newKey]=await pgp.decryptSessionKeys({message:await pgp.readMessage({binaryMessage:rebuilt}),decryptionKeys:cert.privateKey});
 assert.notDeepEqual(Buffer.from(newKey.data),Buffer.from(session.data));
 assert.equal(H(old.bulk),H(after.bulk));assert.notEqual(H(old.bulk),H(fresh.bulk));
 await assert.rejects(dec(rew,rsa.privateKey),/session key|no decryption key packets/i);
 await assert.rejects(dec(rebuilt,rsa.privateKey),/session key|no decryption key packets/i);
 await assert.rejects(dec(enc,cert.privateKey),/session key|no decryption key packets/i);
 for(const [name,packet] of [['rewrap',rew],['fresh',rebuilt]]){
  const bin=await dec(packet,cert.privateKey);assert.deepEqual(bin,bytes);
  const folder=join(outDir,name+'-encrypted');mkdirSync(folder,{recursive:true});writeFileSync(join(folder,file),packet);
 }
 const oldFolder=join(outDir,'rsa-encrypted');mkdirSync(oldFolder,{recursive:true});writeFileSync(join(oldFolder,file),enc);
 rows.push({file,original:enc.length,rewrap:rew.length,fresh:rebuilt.length,rawSha256:H(bytes),preservedBulkSha256:H(after.bulk),replacedBulkSha256:H(fresh.bulk),exact:true});
}
writeFileSync(join(outDir,'disposable-pq.asc'),cert.privateKey.armor(),{mode:0o600});
writeFileSync(join(outDir,'hybrid-results.json'),JSON.stringify({node:process.version,openpgpJsCommit:'12bc9727adc966444b802ea7d482b640dc9ed825',rfc9980AppendixA2:[1,2],packetTuples:{fields:['PKESK version','recipient algorithm','SEIPD version'],rsa:[3,1,1],hybridRewrap:[3,35,1],freshHybrid:[6,35,2]},rows},null,2)+'\n');
console.log('Both RFC vectors and both migration paths passed for',rows.length,'archive artifacts.');

