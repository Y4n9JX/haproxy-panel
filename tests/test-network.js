'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {networkSample,entranceStats}=require('../agent/haproxy-agent');
const net=require('../src/network');
const root=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'net-panel-'));
process.env.DATA_DIR=root;
const {db,now}=require('../src/db');
try {
  const files={
    '/proc/net/route':'eth0 00000000 01 0003 0 0 0 00000000',
    '/proc/net/ipv6_route':'0'.repeat(32)+' 00 0 00 0 0 0 0 00000003 eth0',
    '/proc/net/dev':'eth0: 100 1 2 3 4 5 6 7 200\nlo: 800 1 2 3 4 5 6 7 800',
    '/proc/net/netstat':'IpExt: InOctets OutOctets\nIpExt: 50 100',
    '/proc/net/snmp6':'Ip6InOctets 50\nIp6OutOctets 100'
  };
  const d=networkSample(f=>files[f]||'');
  assert.deepEqual(d.links,[{name:'eth0',rx:100,tx:200}]);
  assert.equal(d.v4,150);assert.equal(d.v6,150);
  const fe=entranceStats(['a','b','not443'].map(name=>({name,bin:10,bout:15,scur:1,stot:11})),
    'frontend a\n bind *:443\n bind :::443\nlisten b\n bind 0.0.0.0:443\nfrontend not443\n bind :8080');
  assert.equal(fe.in_bytes,20);assert.equal(fe.sessions,22);assert.equal(fe.entrance_status,'exact');
  db.prepare("INSERT INTO groups(id,name,created_at,updated_at) VALUES('g','g',?,?)").run(now(),now());
  db.prepare("INSERT INTO servers(id,name,group_id,host,username,created_at,updated_at) VALUES('s','dual','g','local','',?,?)").run(now(),now());
  const save=(ts)=>{net.record(db,'s',d,ts);return net.overview(db,ts).get('s')};
  const ts='2026-12-31T15:58:00Z';
  assert.equal(save(ts).today,null);
  d.links[0].rx+=20;d.links[0].tx+=10;d.v6+=30;
  assert.equal(save(ts).used,30);
  net.setPlan(db,'s',{quota:100,direction:'tx',used:70},ts);
  d.links[0].tx+=4;
  assert.equal(save(ts).remaining,26);
  assert.equal(save(ts).remaining,26);
  d.links[0].tx+=15;
  assert.equal(save('2026-12-31T16:00:00Z').remaining,85);
  d.boot='new';d.links[0].tx=10;
  assert.equal(save('2026-12-31T16:01:00Z').used,25);
  assert.throws(()=>net.setPlan(db,'s',{quota:-1,direction:'both'}));
  console.log('PASS network, quota, reset, month rollover and 443 binds');
} finally {
  db.close();fs.rmSync(root,{recursive:true,force:true});
}
