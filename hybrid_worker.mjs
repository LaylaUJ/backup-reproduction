import * as pgp from './upstream/dist/node/openpgp.mjs';
import {readFileSync,writeFileSync,readdirSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
const [keyfile,source,out]=process.argv.slice(2);
const key=await pgp.readPrivateKey({armoredKey:readFileSync(keyfile,'utf8')});
mkdirSync(out,{recursive:true});
let accepted=[],denied=[];
for(const file of readdirSync(source).sort()){
 const message=await pgp.readMessage({binaryMessage:readFileSync(join(source,file))});
 try{
  const plaintext=await pgp.decrypt({message,decryptionKeys:key,format:'binary'});
  writeFileSync(join(out,file),plaintext.data);accepted.push(file);
 }catch(e){if(!/session key|no decryption key packets/i.test(e.message))throw e;denied.push(file);}
}
console.log(JSON.stringify({accepted,denied}));
