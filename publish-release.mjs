import {readFileSync} from 'node:fs';
import {verifyManifest,digest} from './update-protocol.mjs';
import {updateTrust} from './update-config.mjs';
const manifestBytes=readFileSync('sanad-update.json'),manifest=verifyManifest(manifestBytes,updateTrust),installer=readFileSync('Sanad.exe');
if(manifest.installer.bytes!==installer.length||manifest.installer.sha256!==digest(installer))throw Error('Published installer differs from signed metadata');
if(process.env.GITHUB_REPOSITORY!==updateTrust.repository||process.env.GITHUB_REF_NAME!=='incoming/v'+manifest.version||!/^[a-f0-9]{40}$/.test(process.env.GITHUB_SHA||''))throw Error('Invalid release destination or ref');
const token=process.env.GITHUB_TOKEN;if(!token)throw Error('Publication token missing');
const api='https://api.github.com/repos/'+updateTrust.repository;
async function request(url,method='GET',body,type='application/json'){
 const u=new URL(url);if(u.protocol!=='https:'||!['api.github.com','uploads.github.com'].includes(u.hostname)||u.username||u.password)throw Error('Untrusted publication URL');
 const response=await fetch(url,{method,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','User-Agent':'Sanad-Signed-Release','X-GitHub-Api-Version':'2022-11-28',...(body?{'Content-Type':type}:{})},...(body?{body:Buffer.isBuffer(body)?body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(180000)});
 return response;
}
const existing=await request(api+'/releases/tags/v'+manifest.version);let release;
if(existing.status===200){release=await existing.json();if(!release.draft||release.target_commitish!==process.env.GITHUB_SHA)throw Error('Existing published version will not be overwritten');}
else if(existing.status===404){
 const response=await request(api+'/releases','POST',{tag_name:'v'+manifest.version,target_commitish:process.env.GITHUB_SHA,name:'Sanad '+manifest.version,body:manifest.notesAr,draft:true,prerelease:false});if(!response.ok)throw Error('Cannot create release (HTTP '+response.status+')');release=await response.json();
}else throw Error('Cannot inspect previous release (HTTP '+existing.status+')');
for(const [name,data,type]of [['Sanad.exe',installer,'application/octet-stream'],['sanad-update.json',manifestBytes,'application/json']]){
 const uploaded=release.assets?.find(a=>a.name===name);
 if(uploaded){
  const response=await request(uploaded.url);if(!response.ok)throw Error('Cannot verify existing draft asset');
  // GitHub's asset API requires the octet-stream Accept header for file data;
  // use its public draft metadata digest instead when resuming an interrupted run.
  if(uploaded.digest!=='sha256:'+digest(data)||uploaded.size!==data.length)throw Error('Draft asset differs; refusing replacement');
  continue;
 }
 const upload='https://uploads.github.com/repos/'+updateTrust.repository+'/releases/'+release.id+'/assets?name='+encodeURIComponent(name);
 const response=await request(upload,'POST',data,type);if(!response.ok)throw Error('Cannot upload signed asset (HTTP '+response.status+')');
 const asset=await response.json();if(asset.size!==data.length||asset.digest!=='sha256:'+digest(data))throw Error('Uploaded asset verification failed');
}
const published=await request(api+'/releases/'+release.id,'PATCH',{draft:false,make_latest:'true'});if(!published.ok)throw Error('Cannot publish verified assets');
console.log('Published verified Sanad '+manifest.version+' with installer SHA256 '+manifest.installer.sha256);
