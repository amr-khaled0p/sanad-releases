// No client credentials. Ed25519 signs the exact payload bytes, including repository
// and version. The transport cannot replace notes, executable, size or destination.
import {createPublicKey,verify,createHash} from 'node:crypto';
export const MAX_INSTALLER_BYTES=100*1024*1024;
export const MAX_MANIFEST_BYTES=32768;
const versionPattern=/^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/;
export function compareVersions(a,b){
 if(typeof a!=='string'||typeof b!=='string'||!versionPattern.test(a)||!versionPattern.test(b))throw Error('Invalid stable version');
 const x=a.split('.').map(Number),y=b.split('.').map(Number);
 for(let i=0;i<3;i++)if(x[i]!==y[i])return Math.sign(x[i]-y[i]);return 0;
}
function exact(value,keys){if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).sort().join('|')!==keys.sort().join('|'))throw Error('Invalid update metadata');}
function base64(text,max){if(typeof text!=='string'||text.length>max||!text.length||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text))throw Error('Invalid update encoding');return Buffer.from(text,'base64');}
export function verifyManifest(bytes,trust){
 if(!Buffer.isBuffer(bytes))bytes=Buffer.from(bytes);
 if(bytes.length>MAX_MANIFEST_BYTES)throw Error('Update metadata too large');
 const envelope=JSON.parse(bytes.toString('utf8'));exact(envelope,['payload','signature']);
 const payload=base64(envelope.payload,28000),signature=base64(envelope.signature,100);
 if(signature.length!==64)throw Error('Invalid update signature');
 const key=createPublicKey(trust.publicKey);if(key.asymmetricKeyType!=='ed25519'||!verify(null,payload,key,signature))throw Error('Untrusted update signature');
 const m=JSON.parse(payload.toString('utf8'));exact(m,['schema','product','repository','version','publishedAt','minimumVersion','platform','installer','notesAr']);
 if(m.schema!==1||m.product!=='sanad'||m.repository!==trust.repository||m.platform!=='win32-x64')throw Error('Update belongs to a different product');
 compareVersions(m.version,m.minimumVersion);
 if(compareVersions(m.version,m.minimumVersion)<=0)throw Error('Invalid minimum update version');
 if(typeof m.publishedAt!=='string'||!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(m.publishedAt)||!Number.isFinite(Date.parse(m.publishedAt)))throw Error('Invalid release timestamp');
 if(typeof m.notesAr!=='string'||m.notesAr.length>8000||/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(m.notesAr))throw Error('Invalid release notes');
 exact(m.installer,['name','sha256','bytes']);
 if(m.installer.name!=='Sanad.exe'||typeof m.installer.sha256!=='string'||!/^[a-f0-9]{64}$/.test(m.installer.sha256)||!Number.isSafeInteger(m.installer.bytes)||m.installer.bytes<1024||m.installer.bytes>MAX_INSTALLER_BYTES)throw Error('Invalid installer metadata');
 return Object.freeze({...m,installer:Object.freeze(m.installer)});
}
export function requireUpgrade(m,current,highest=current){
 if(compareVersions(m.version,current)<=0||compareVersions(m.version,highest)<0)throw Error('Downgrade or stale update refused');
 if(compareVersions(current,m.minimumVersion)<0)throw Error('An intermediate update is required');
}
const githubHosts=new Set(['api.github.com','github.com','release-assets.githubusercontent.com','objects.githubusercontent.com']);
export function safeGitHubURL(input){const url=new URL(input);if(url.protocol!=='https:'||url.username||url.password||url.port||!githubHosts.has(url.hostname)||url.hash)throw Error('Untrusted update URL');return url;}
export function releaseURL(repository,version,asset){
 if(!/^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/.test(repository)||!versionPattern.test(version)||!['Sanad.exe','sanad-update.json'].includes(asset))throw Error('Invalid release destination');
 return `https://github.com/${repository}/releases/download/v${version}/${asset}`;
}
// Manual redirects validate every hop. No caller headers or credentials are forwarded.
export async function githubRequest(url,{signal,fetcher=fetch,accept='application/octet-stream'}={}){
 for(let i=0;i<6;i++){
  const response=await fetcher(safeGitHubURL(url),{signal,redirect:'manual',headers:{Accept:accept,'User-Agent':'Sanad-Updater','X-GitHub-Api-Version':'2022-11-28'}});
  if([301,302,303,307,308].includes(response.status)){
   const location=response.headers.get('location');await response.body?.cancel();if(!location)throw Error('Invalid update redirect');url=new URL(location,url).href;continue;
  }
  if(!response.ok){await response.body?.cancel();throw Error('Update server unavailable');}
  return response;
 }
 throw Error('Too many update redirects');
}
export async function boundedBytes(response,limit){
 const declared=response.headers.get('content-length');if(declared&&(!/^\d+$/.test(declared)||Number(declared)>limit)){await response.body?.cancel();throw Error('Update response too large');}
 const chunks=[];let size=0;
 if(!response.body)throw Error('Empty update response');
 for await(const chunk of response.body){size+=chunk.length;if(size>limit)throw Error('Update response too large');chunks.push(chunk);}
 return Buffer.concat(chunks);
}
export async function latestManifest(trust,{signal,fetcher=fetch}={}){
 const response=await githubRequest(`https://api.github.com/repos/${trust.repository}/releases/latest`,{signal,fetcher,accept:'application/vnd.github+json'});
 const release=JSON.parse((await boundedBytes(response,256*1024)).toString('utf8'));
 if(release.draft!==false||release.prerelease!==false||typeof release.tag_name!=='string'||!release.tag_name.startsWith('v'))throw Error('Stable release required');
 const version=release.tag_name.slice(1);compareVersions(version,version);
 const metadata=await githubRequest(releaseURL(trust.repository,version,'sanad-update.json'),{signal,fetcher});
 const bytes=await boundedBytes(metadata,MAX_MANIFEST_BYTES),manifest=verifyManifest(bytes,trust);
 if(manifest.version!==version)throw Error('Release tag differs from signed version');
 return {manifest,bytes};
}
export const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
