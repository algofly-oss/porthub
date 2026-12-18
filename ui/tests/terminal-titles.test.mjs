import assert from 'node:assert/strict';
import test from 'node:test';
import { savedWorkspace, recoverSessions, restoreLayout, replaceSession, rememberTitle, restoreTitles } from '../src/components/User/components/Terminals/layout.mjs';
const sessions = [{id:'old-a',hostId:'host',workspaceId:'a'}, {id:'old-b',hostId:'host',workspaceId:'b'}];
const layout = {active:'old-a',groups:sessions.map(s=>({id:s.id,ids:[s.id],focus:s.id}))};
test('custom names survive stale layout writes, refresh and new SSH IDs independently on the same host', () => {
  let names = rememberTitle({}, layout.groups[0], sessions, 'Build');
  names = rememberTitle(names, layout.groups[1], sessions, 'Logs');
  const saved = savedWorkspace(layout, sessions); // another browser wrote the old layout
  const live = sessions.map(s=>({...s,id:s.id.replace('old','new')}));
  const restoredSessions = recoverSessions(saved, live, [{id:'host'}]);
  assert.equal(restoredSessions.length,2,'Do not create duplicate recovery terminals for an already reconnected workspace');
  const restored = restoreTitles(restoreLayout(saved, restoredSessions),restoredSessions,names);
  assert.equal(restored.active,'new-a');
  assert.deepEqual(restored.groups.map(g=>g.title),['Build','Logs']);
  const reconnected = replaceSession(restored,'new-a','latest-a');
  assert.equal(reconnected.groups[0].title,'Build');
  assert.equal(reconnected.groups[0].sessionTitles['latest-a'],'Build');
});
test('legacy saved titles and named split workspaces survive replacement', () => {
  const group = {id:'old-a',ids:['old-a','old-b'],focus:'old-b',title:'Production',sessionTitles:{'old-b':'Logs'}};
  const saved = savedWorkspace({groups:[group],active:'old-a'},sessions);
  const live = sessions.map(s=>({...s,id:s.id.replace('old','new')}));
  const restored = restoreLayout(saved,live);
  assert.equal(restored.groups.length,1);
  assert.equal(restored.groups[0].title,'Production');
  assert.equal(restored.groups[0].sessionTitles['new-b'],'Logs');
  assert.equal(restored.groups[0].focus,'new-b');
});
test('font size follows an open terminal through SSH replacement and expires on close', () => {
  const saved = savedWorkspace(layout, [{...sessions[0], fontSize: 18}, sessions[1]]);
  const live = sessions.map(s => ({...s, id:s.id.replace('old','new')}));
  const recovered = recoverSessions(saved, live, [{id:'host'}]);
  assert.deepEqual(recovered.map(s => s.fontSize), [18, 14]);
  const remaining = { groups:[{id:'new-b', ids:['new-b'], focus:'new-b'}], active:'new-b' };
  const closed = savedWorkspace(remaining, recovered);
  assert.equal(closed.sessionRefs.length, 1);
  assert.equal('fontSize' in closed.sessionRefs[0], false);
  const fresh = recoverSessions(closed, [{...live[0], workspaceId:'new-tab'}], [{id:'host'}]);
  assert.equal(fresh[0].fontSize, 14);
});
