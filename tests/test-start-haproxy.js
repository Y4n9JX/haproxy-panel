'use strict';
const assert=require('node:assert/strict');
const {startHaproxy}=require('../agent/haproxy-agent');
(async()=>{
  let commands=[];
  const ops={check:p=>({ok:true,output:'valid '+p}),run:async c=>{commands.push(c);return {ok:true,output:'started'}},state:()=> 'active'};
  const result=await startHaproxy({config_path:'/etc/haproxy/haproxy.cfg',service_name:'haproxy'},ops);
  assert.equal(result.started,true);
  assert.equal(result.service_state,'active');
  assert.deepEqual(commands,['systemctl enable --now haproxy 2>&1']);
  commands=[];
  await assert.rejects(()=>startHaproxy({config_path:'/bad.cfg'},{...ops,check:()=>({ok:false,output:'syntax error'})}),/校验失败/);
  assert.deepEqual(commands,[]);
  await assert.rejects(()=>startHaproxy({}, {...ops,state:()=> 'failed'}),/启动失败/);
  console.log('PASS start validates before enable, then confirms the service is active');
})().catch(e=>{console.error(e);process.exitCode=1});
