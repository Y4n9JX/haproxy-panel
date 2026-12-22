'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const net=require('node:net');
const {readStatUnix}=require('../agent/haproxy-agent');

async function run(){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'haproxy-stats-'));
  const socketPath=path.join(dir,'admin.sock');
  const expected='Name: HAProxy\nPid: 456\n# pxname,svname,bin,bout\nfe_tls,FRONTEND,123,456\n';
  const server=net.createServer(socket=>{
    let command='';
    socket.on('data',chunk=>{
      command+=chunk;
      if(command.includes('show info;show stat\n')) socket.end(expected);
    });
  });
  try{
    await new Promise((resolve,reject)=>server.listen(socketPath,error=>error?reject(error):resolve()));
    assert.equal(await readStatUnix(socketPath),expected);
    console.log('PASS Agent reads HAProxy Unix stats socket without socat or nc');
  }finally{
    await new Promise(resolve=>server.close(resolve));
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
run().catch(error=>{console.error(error);process.exitCode=1});
