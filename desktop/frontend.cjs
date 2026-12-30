'use strict'
// Desktop presentation controller. The native view speaks only to this process
// via private stdin/stdout pipes. No browser, embedded web engine or JS server.
const {spawn}=require('node:child_process')
const fs=require('node:fs')
const path=require('node:path')
const http=require('node:http')
const {createInterface}=require('node:readline')
const {setTimeout:delay}=require('node:timers/promises')
const {isSea}=require('node:sea')
const bin=isSea()?path.dirname(process.execPath):__dirname
const [folder,kind,...options]=process.argv.slice(2)
const ui={pages:['虚拟组网','网络代理','文件互传','设置'],modes:['自动分流','增强自动分流','全局代理','指定代理，其余直连','指定直连，其余代理','自定义规则']}
const jobStatus={pending:'待确认',waiting:'等待对方',queued:'排队中',running:'传输中',retrying:'等待重连',paused:'已暂停',completed:'已校验',rejected:'已拒绝',cancelled:'已取消',failed:'失败'}
const modes=['auto','enhanced','global','include','exclude','custom']
const size=bytes=>{
  const n=Math.max(0,Number(bytes)||0),k=Math.min(4,Math.floor(Math.log(Math.max(1,n))/Math.log(1024)))
  return Number((n/1024**k).toFixed(1))+' '+['B','KiB','MiB','GiB','TiB'][k]
}
function present(reply){
  const s=reply.State
  if(!s)return reply
  for(const field of ['Peers','Exits','Interfaces','Allow','Labels','Jobs'])s[field]??=[]
  s.Badge=s.Device+'   /   '+s.IP+'     ·     '+(s.System?'系统 TUN':'用户态网络')
  const online=s.Peers.filter(p=>p.Path!=='unreachable').length
  s.Summary=(s.Shared?'全员共管':'建网者  '+s.Owner)+'    ·    '+online+' / '+s.Peers.length+' 个对端路径可用'
  if(s.FirewallError)s.Summary+='    ·    请检查虚拟网卡防火墙'
  for(const p of s.Peers){
    p.Route=p.Path==='unreachable'?'暂无路径':(p.Path.startsWith('TURN')?'中继':'直连')+(p.Path.includes('udp6')?'  ·  IPv6':'  ·  IPv4')
    p.DirectText=size(p.DirectBytes)
    p.RelayText=size(p.RelayBytes)
  }
  for(const x of s.Exits)x.Caption=x.Name+'   ·   '+x.Address+({ready:'',offline:'   离线'}[x.State]??'   服务不可达')
  for(const x of s.Exits)if(x.State==='ready'&&x.Reachable)x.Caption+='   ·   '+x.LatencyMS+' ms   '+x.KiBps+' KiB/s'
  s.Exits.sort((a,b)=>Number(b.State==='ready')-Number(a.State==='ready')||a.Name.localeCompare(b.Name))
  for(const j of s.Jobs){
    j.Caption=j.Files[0].Name+(j.Files.length>1?' 等 '+j.Files.length+' 项':'')
    j.DirectionText=j.Direction==='send'?'发送':'接收'
    j.StatusText=jobStatus[j.State]??j.State
    j.ProgressText=size(j.Done)+' / '+size(j.Total)
    j.SpeedText=size(j.Speed)+'/s'
    j.Percent=j.State==='completed'?1000:Math.min(1000,Math.floor(1000*j.Done/Math.max(1,j.Total)))
    j.CanAccept=j.State==='pending'&&j.Direction==='receive'
    j.Active=['pending','queued','running','waiting','paused','retrying'].includes(j.State)
  }
  return reply
}

let core,ep,exited=false,closing=false,errText='',cleanShutdown=false
function readEndpoint(){
  let value
  try{
    const file=path.join(folder,'control.key')
    const info=fs.lstatSync(file)
    if(!info.isFile()||info.size>4096)throw Error('本机控制文件类型或大小异常')
    value=JSON.parse(fs.readFileSync(file,'utf8'))
  }
  catch(e){if(e.code==='ENOENT')return;throw e}
  const m=/^127\.0\.0\.1:([1-9]\d{0,4})$/.exec(value.Addr)
  if(!m||+m[1]>65535||!/^[a-zA-Z0-9]{32,128}$/.test(value.Token))throw Error('本机控制地址无效')
  return {port:+m[1],token:value.Token,pid:value.PID,desktopHost:value.DesktopHost===true,api:value.DesktopAPI??0,
    version:typeof value.CoreVersion==='string'?value.CoreVersion:'',desktopReconnect:value.DesktopReconnect===true}
}
// A window is bound to one core. An attached client must not send its old
// token to a reused port or silently take over a replaced process.
function currentSession(){
  const current=readEndpoint()
  return current&&current.port===ep.port&&current.token===ep.token&&current.pid===ep.pid
}
async function connect(){
  const previous=readEndpoint()
  if(kind==='resume'){
    if(!previous?.desktopHost||previous.pid!==Number(options[0]))throw Error('静默节点已更换，请重新打开')
    return previous
  }
  if(kind==='attach'){
    if(!previous)throw Error('当前目录没有运行中的节点')
    return previous
  }
  core=spawn(path.join(bin,'norain3.exe'),['-dir',folder,'desktop-host',...options],
    {windowsHide:true,stdio:['pipe','ignore','pipe']})
  core.stderr.setEncoding('utf8')
  core.stderr.on('data',s=>{errText=(errText+s).slice(-2048)})
  core.on('error',e=>{errText=e.message;exited=true})
  core.on('exit',code=>{exited=true;cleanShutdown=code===0})
  core.on('close',()=>{exited=true})
  for(let i=0;i<120;i++){
    await delay(90)
    if(exited||closing)throw Error(errText.trim()||'本机节点已结束')
    const fresh=readEndpoint()
    if(fresh&&fresh.token!==previous?.token&&fresh.pid===core.pid)return fresh
  }
  throw Error('启动超时，请检查配置目录权限')
}
function dispatch(q){
  if(q.Action==='use'){
    if(!modes.includes(q.Mode)||!q.Interface||!q.Peer)throw Error('请选择出口、网卡和分流模式')
    if(q.Mode==='global')q.Rules=''
  }
  if(q.Action==='provide'&&!q.Allow.length&&!q.Public.Host)throw Error('请选择允许使用出口的成员')
  if(q.Action==='send')q.Paths=[...new Set(q.Paths.map(p=>path.resolve(p)))]
  if(q.Action==='explain')q.Name=q.Name.trim()
  return new Promise((resolve,reject)=>{
    const req=http.request({hostname:'127.0.0.1',port:ep.port,path:'/api',method:'POST',agent:false,
      headers:{'Content-Type':'application/json',Authorization:'Bearer '+ep.token}},res=>{
      if(res.statusCode!==200){res.resume();reject(Error('本机控制请求失败 '+res.statusCode));return}
      let body=''
      res.setEncoding('utf8')
      res.on('data',s=>{body+=s;if(body.length>64*1024*1024)res.destroy(Error('响应过大'))})
      res.on('error',reject)
      res.on('end',()=>{try{resolve(present(JSON.parse(body)))}catch(e){reject(e)}})
    })
    req.setTimeout(q.Action==='send'?1200000:90000,()=>req.destroy(Error('请求超时')))
    req.once('error',reject);req.end(JSON.stringify(q))
  })
}
function finish(){
  if(closing)return
  closing=true
  core?.stdin.end()
}
async function main(){
  const lines=createInterface({input:process.stdin,crlfDelay:Infinity})
  lines.on('close',finish)
  process.stdout.on('error',finish)
  try{
    ep=await connect()
    if(ep.api!==0&&ep.api!==1)throw Error('本机核心的管理接口与当前桌面不兼容，请使用对应版本的桌面程序。')
    process.stdout.write(JSON.stringify({Pages:ui.pages,Modes:ui.modes,DesktopReconnect:ep.desktopReconnect,
      DesktopAPI:ep.api,CoreVersion:ep.version})+'\n')
    for await(const line of lines){
      if(closing)break
      try{
        if(exited||!currentSession()){
          if(kind!=='start')cleanShutdown=true
          throw Error('原控制会话已结束')
        }
        const q=JSON.parse(line)
        const answer=await dispatch(q)
        if(q.Action==='desktop-detach'&&answer.Message==='silent'&&!answer.Error&&core){
          // The child has acknowledged that closing stdin must not stop it.
          core.stderr.destroy()
          core.unref()
        }
        process.stdout.write(JSON.stringify(answer)+'\n')
      }catch(e){
        // Shutdown withdraws control.key shortly before process exit.
        // Let the owned child report its exit code before identifying a crash.
        if(kind==='start'&&!exited)await delay(140)
        if(kind!=='start'){
          try{if(!currentSession())cleanShutdown=true}catch{}
        }
        process.stdout.write(JSON.stringify({Error:errText.trim()||e.message,Ended:exited||cleanShutdown,CleanShutdown:cleanShutdown})+'\n')
      }
    }
  }catch(e){process.stdout.write(JSON.stringify({Error:e.message,Ended:exited,CleanShutdown:cleanShutdown})+'\n')}
  finally{finish();lines.close()}
}
main()
