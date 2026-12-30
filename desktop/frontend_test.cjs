'use strict'
// Run with node --test desktop/frontend_test.cjs. No real profile or core is used.
const {test}=require('node:test')
const assert=require('node:assert/strict')
const {spawn}=require('node:child_process')
const {once}=require('node:events')
const fs=require('node:fs')
const http=require('node:http')
const os=require('node:os')
const path=require('node:path')
const readline=require('node:readline')

async function attached(t,fields={},args=['attach'],reply={Message:'OK'}){
  const folder=fs.mkdtempSync(path.join(os.tmpdir(),'norain-attach-'))
  let requests=0
  const server=http.createServer((req,res)=>{
    requests++
    req.resume()
    res.setHeader('Content-Type','application/json')
    res.end(JSON.stringify(reply))
  })
  const listening=once(server,'listening')
  server.listen(0,'127.0.0.1')
  await listening
  const save=token=>fs.writeFileSync(path.join(folder,'control.key'),JSON.stringify({
    Addr:'127.0.0.1:'+server.address().port,Token:token,...fields
  }))
  save('a'.repeat(48))
  const p=spawn(process.execPath,[path.join(__dirname,'frontend.cjs'),folder,...args],{windowsHide:true,stdio:['pipe','pipe','inherit']})
  const output=readline.createInterface({input:p.stdout})[Symbol.asyncIterator]()
  const read=async()=>JSON.parse((await output.next()).value)
  t.after(async()=>{
    p.stdin.end()
    if(p.exitCode===null){
      const timer=setTimeout(()=>p.kill(),3000)
      await once(p,'exit')
      clearTimeout(timer)
    }
    server.close()
    fs.unlinkSync(path.join(folder,'control.key'))
    fs.rmdirSync(folder)
  })
  return {
    hello:await read(),requests:()=>requests,rotate:()=>save('b'.repeat(48)),
    state(){p.stdin.write('{"Action":"state"}\n');return read()}
  }
}

test('shared networks never display a privileged founder',{timeout:10000},async t=>{
  const state={Shared:true,Owner:'first-peer',Device:'me',IP:'10.66.0.3'}
  const app=await attached(t,{},['attach'],{State:state})
  const {Summary}= (await app.state()).State
  assert.match(Summary,/全员共管/)
  assert.doesNotMatch(Summary,/first-peer|建网者/)
})
test('an old core works with only the baseline management API',{timeout:10000},async t=>{
  const app=await attached(t)
  assert.equal(app.hello.DesktopAPI,0)
  assert.equal(app.hello.DesktopReconnect,false)
  assert.equal((await app.state()).Message,'OK')
  assert.equal(app.requests(),1)
})
test('an incompatible API cannot receive a control request',{timeout:10000},async t=>{
  const app=await attached(t,{DesktopAPI:99})
  assert.match(app.hello.Error,/管理接口/)
  assert.equal(app.requests(),0)
})
test('an attached window does not follow a replaced node',{timeout:10000},async t=>{
  const app=await attached(t,{DesktopAPI:1,CoreVersion:'3.0.2-dev.2',DesktopReconnect:true})
  assert.equal(app.hello.DesktopAPI,1)
  assert.equal(app.hello.DesktopReconnect,true)
  assert.equal(app.hello.CoreVersion,'3.0.2-dev.2')
  app.rotate()
  const reply=await app.state()
  assert.equal(reply.Ended,true)
  assert.equal(reply.CleanShutdown,true)
  assert.equal(app.requests(),0)
})

test('resume binds to the original silent desktop core',{timeout:10000},async t=>{
  const app=await attached(t,{PID:45,DesktopHost:true},['resume','45'])
  assert.equal((await app.state()).Message,'OK')
  app.rotate()
  assert.equal((await app.state()).Ended,true)
  assert.equal(app.requests(),1)
})
for(const fields of [{PID:46,DesktopHost:true},{PID:45,DesktopHost:false}]){
  test('resume rejects a different PID or independent node '+JSON.stringify(fields),{timeout:10000},async t=>{
    const app=await attached(t,fields,['resume','45'])
    assert.match(app.hello.Error,/静默节点/)
    assert.equal(app.requests(),0)
  })
}
