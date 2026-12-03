#!/usr/bin/env python3
"""Exercise foreground detection on real PTYs; never touches existing tmux sessions."""
import importlib.util, pathlib, tempfile, os, pty, subprocess, time, shutil, signal, uuid
spec=importlib.util.spec_from_file_location('context', str(pathlib.Path(__file__).resolve().parents[1] / 'crates/porthub-api/src/registered_ssh/terminal-context.py'))
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
root=pathlib.Path(tempfile.mkdtemp(prefix='ph-context-test-'))
children=[];fds=[];sockets=[]
def shell(directory):
 record=root/uuid.uuid4().hex;record.mkdir(mode=0o700)
 pid,fd=pty.fork()
 if pid==0:
  (record/'identity').write_text(pathlib.Path('/proc/self/stat').read_text())
  os.chdir(directory);os.execv('/bin/bash',['bash','--noprofile','--norc'])
 children.append(pid);fds.append(fd)
 return pid,fd,record
def until(record,expected,application=None):
 end=time.time()+8;last=None
 while time.time()<end:
  try:
   last=mod.inspect(str(record),'')
   if last['directory']==str(expected) and last['application']==application:return last
  except Exception as exc:last=str(exc)
  time.sleep(.1)
 raise AssertionError(last)
try:
 a=root/'work a';a.mkdir();b=root/'work b';b.mkdir()
 pid,fd,record=shell(a);pid2,fd2,record2=shell(b)
 until(record,a);until(record2,b)
 os.write(fd,b"cd '../work b'\n")
 until(record,b)
 exe=root/'codex';shutil.copy('/bin/sleep',exe)
 os.write(fd,(str(exe)+' 120\n').encode());until(record,b,'codex')
 os.write(fd,b'\x03');until(record,b)
 if shutil.which('tmux'):
  socket='ph-context-'+uuid.uuid4().hex;sockets.append(socket)
  os.write(fd,('tmux -L '+socket+' new-session -s test -c "'+str(a)+'" "'+str(exe)+' 120"\n').encode())
  until(record,a,'codex')
  until(record2,b)
 print('PASS shell cd, two independent PTYs, foreground Codex executable, tmux active pane')
finally:
 for name in sockets:subprocess.run(['tmux','-L',name,'kill-server'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 for pid in children:
  try:os.kill(pid,signal.SIGHUP)
  except ProcessLookupError:pass
 for fd in fds:os.close(fd)
 shutil.rmtree(root)
