'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const net=require('node:net');
const {readStatUnix,readStatTcp}=require('../agent/haproxy-agent');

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
    await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));

    const tcpServer=net.createServer(socket=>{
      let command='';
      socket.on('data',chunk=>{
        command+=chunk;
        if(command.includes('show info;show stat\n')) socket.end(expected);
      });
    });
    await new Promise((resolve,reject)=>tcpServer.listen(0,'127.0.0.1',error=>error?reject(error):resolve()));
    const port=tcpServer.address().port;
    assert.equal(await readStatTcp('127.0.0.1:'+port),expected);
    await new Promise((resolve,reject)=>tcpServer.close(error=>error?reject(error):resolve()));
    console.log('PASS Agent reads HAProxy Unix and TCP stats sockets without socat or nc');
  }finally{
    if(server.listening) await new Promise(resolve=>server.close(resolve));
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
run().catch(error=>{console.error(error);process.exitCode=1});
