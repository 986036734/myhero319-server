"""One-click service backend. Uses saved current arguments and existing SQLite.

Starts hidden Windows processes, adopts only matching listeners, never kills a
service or resets/restores a database. stdout is JSON-lines for the small GUI.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager, closing
import configparser
import ctypes
from ctypes import wintypes
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys
import time
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
POWERSHELL=Path(os.environ.get('WINDIR',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'


def emit(event,message,**data):
    print(json.dumps(dict(event=event,message=message,**data),ensure_ascii=True),flush=True)


def powershell(code,data=None):
    result=subprocess.run([str(POWERSHELL),'-NoProfile','-NonInteractive','-Command',
        "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "+code],
        input=json.dumps(data) if data is not None else None,capture_output=True,
        text=True,encoding='utf-8',errors='replace',timeout=25,
        creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or 'Windows process operation failed')
    return json.loads(result.stdout.lstrip('\ufeff')) if result.stdout.strip() else None


def listeners():
    """Read IPv4 listener owners; no probes or unrelated process enumeration."""
    size=wintypes.DWORD()
    api=ctypes.WinDLL('iphlpapi').GetExtendedTcpTable
    api.argtypes=[ctypes.c_void_p,ctypes.POINTER(wintypes.DWORD),wintypes.BOOL,
                  wintypes.ULONG,wintypes.ULONG,wintypes.ULONG]
    api.restype=wintypes.DWORD
    code=api(None,ctypes.byref(size),False,2,3,0)
    if code not in (0,122):raise ctypes.WinError(code)
    for _ in range(3):
        buffer=ctypes.create_string_buffer(size.value)
        code=api(buffer,ctypes.byref(size),False,2,3,0)
        if code!=122:break
    if code:raise ctypes.WinError(code)
    count,=struct.unpack_from('<I',buffer)
    result={}
    for index in range(count):
        state,addr,port,_,_,pid=struct.unpack_from('<6I',buffer,4+index*24)
        if state==2:result[socket.ntohs(port&0xffff)]=pid
    return result


def process_commands(pids):
    if not pids:return {}
    query=' OR '.join('ProcessId='+str(int(p)) for p in sorted(set(pids)))
    result=powershell("@(Get-CimInstance Win32_Process -Filter '"+query+
        "' | Select-Object ProcessId,CommandLine,ExecutablePath) | ConvertTo-Json -Compress")
    if isinstance(result,dict):result=[result]
    return {int(p['ProcessId']):p for p in (result or [])}


def windows_argv(command):
    count=ctypes.c_int()
    api=ctypes.WinDLL('shell32').CommandLineToArgvW
    api.argtypes=[wintypes.LPCWSTR,ctypes.POINTER(ctypes.c_int)]
    api.restype=ctypes.POINTER(wintypes.LPWSTR)
    values=api(command,ctypes.byref(count))
    if not values:raise ctypes.WinError()
    try:return [values[i] for i in range(count.value)]
    finally:
        free=ctypes.WinDLL('kernel32').LocalFree
        free.argtypes=[ctypes.c_void_p];free.restype=ctypes.c_void_p
        free(values)


def same_command(process,executable,arguments):
    command=process.get('CommandLine') if process else None
    if not command:return False
    actual=windows_argv(command)
    expected=[str(executable),*arguments]
    return [v.casefold() for v in actual]==[v.casefold() for v in expected]


def scoped(root,value):
    path=Path(value).resolve()
    if not path.is_relative_to(root):raise ValueError('配置路径不属于当前工程：'+str(path))
    return path


def option(arguments,name,default=None):
    try:return arguments[arguments.index(name)+1]
    except ValueError:return default
    except IndexError:raise ValueError('启动参数缺少值：'+name)


def load_config(root,path):
    data=json.loads(path.read_text(encoding='utf-8-sig'))
    original=Path(data['working_directory'])
    def rebase(value):
        if not isinstance(value,str):raise ValueError('启动参数格式错误')
        if value.casefold().startswith(str(original).casefold()+os.sep):
            return str(root/value[len(str(original))+1:])
        return value
    python=Path(data['python_executable'])
    if not python.is_file():raise ValueError('找不到 Python：'+str(python))
    gateway=[rebase(v) for v in data['gateway_args']]
    http=[rebase(v) for v in data['http_args']]
    client=scoped(root,rebase(data['client_executable']))
    if scoped(root,option(http,'--client-dir'))!=client.parent:
        raise ValueError('更新服务与原客户端目录不一致')
    if gateway[:2]!=['-B',str(root/'server/myhero_gateway.py')]:
        raise ValueError('网关启动入口不符合当前工程')
    if http[:3]!=['-B',str(root/'tools/myhero_original_probe.py'),'serve']:
        raise ValueError('更新服务启动入口不符合当前工程')
    if option(gateway,'--host','127.0.0.1')!='127.0.0.1':
        raise ValueError('一键程序只开启本机兼容服')
    account=scoped(root,option(gateway,'--account-db'))
    if account!=scoped(root,option(http,'--account-db')):
        raise ValueError('两个服务的存档路径不一致')
    if not account.is_file():raise ValueError('原存档数据库不存在，已停止启动：'+str(account))
    with closing(sqlite3.connect(account.as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute('PRAGMA quick_check').fetchone()[0]!='ok':
            raise ValueError('存档数据库检查未通过，请保留现有文件并检查日志')
    server_list=scoped(root,option(gateway,'--server-list'))
    config=configparser.ConfigParser();config.read(server_list,encoding='utf-8-sig')
    login=int(option(gateway,'--port',config.get('loginserver','port')))
    game=int(option(gateway,'--game-port'))
    web=int(option(http,'--port'))
    for p in (login,game,web):
        if not 1024<=p<=65535:raise ValueError('本地端口配置无效')
    if len({login,game,web})!=3:raise ValueError('本地服务端口不能重复')
    for args in (gateway,http):
        for flag in ('--server-list','--room-spawn-file','--shop-catalog','--equipment-catalog','--signin-catalog',
                     '--battle-collision-file','--battle-world-file','--battle-environment-file','--data-index'):
            value=option(args,flag)
            if value is not None and not scoped(root,value).is_file():
                raise ValueError('缺少启动文件：'+value)
    if not client.is_file():raise ValueError('找不到原客户端：'+str(client))
    return dict(python=python,gateway=gateway,http=http,client=client,account=account,
                services=[dict(key='gateway',name='登录／游戏网关',ports=[login,game],args=gateway),
                          dict(key='http',name='注册／更新服务',ports=[web],args=http)])


def ping(port):
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=.6) as sock:
            payload=b'\0\1myhero oneclick health'
            sock.sendall(struct.pack('<I',len(payload))+payload)
            data=b''
            while len(data)<4:
                part=sock.recv(4-len(data))
                if not part:return False
                data+=part
            size,=struct.unpack('<I',data)
            if size!=len(payload):return False
            data=b''
            while len(data)<size:
                part=sock.recv(size-len(data))
                if not part:return False
                data+=part
            return data==payload
    except OSError:return False


def healthy(spec):
    if spec['key']=='gateway':return all(ping(p) for p in spec['ports'])
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{spec['ports'][0]}/register",timeout=1) as r:
            return r.status==200
    except OSError:return False


_children=[]


def launch(root,python,args,out,err):
    # Give each detached service real file handles. A PowerShell intermediary
    # with captured output can keep pipe handles alive after its parent exits.
    with out.open('wb') as stdout,err.open('wb') as stderr:
        process=subprocess.Popen([str(python),*args],cwd=root,stdin=subprocess.DEVNULL,
            stdout=stdout,stderr=stderr,close_fds=True,
            creationflags=subprocess.CREATE_NO_WINDOW|subprocess.CREATE_NEW_PROCESS_GROUP)
    _children.append(process)
    return process.pid


@contextmanager
def startup_lock(root):
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR]
    kernel.CreateMutexW.restype=wintypes.HANDLE
    name='Local\\MyHeroServiceStart_'+hashlib.sha256(str(root).casefold().encode()).hexdigest()[:20]
    handle=kernel.CreateMutexW(None,False,name)
    if not handle:raise ctypes.WinError(ctypes.get_last_error())
    kernel.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    kernel.ReleaseMutex.argtypes=[wintypes.HANDLE]
    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
    acquired=False
    try:
        result=kernel.WaitForSingleObject(handle,15000)
        if result not in (0,128):raise RuntimeError('另一处正在启动服务，请稍后重新检查')
        acquired=True;yield
    finally:
        if acquired:kernel.ReleaseMutex(handle)
        kernel.CloseHandle(handle)


def write_json(path,data):
    temp=path.with_name(path.name+'.'+str(os.getpid())+'.tmp')
    temp.write_text(json.dumps(data,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')
    os.replace(temp,path)


def ensure(root,config_path,runtime):
    config=load_config(root,config_path)
    runtime.mkdir(exist_ok=True,parents=True)
    with startup_lock(root):
        # Check all occupied ports before starting anything. An occupied port
        # never authorizes stopping a game connection or an unrelated program.
        owners=listeners()
        known=process_commands({owners[p] for s in config['services'] for p in s['ports'] if p in owners})
        for spec in config['services']:
            pids={owners[p] for p in spec['ports'] if p in owners}
            if len(pids)>1 or any(not same_command(known.get(pid),config['python'],spec['args']) for pid in pids):
                raise RuntimeError(spec['name']+'端口被其他进程或不同配置占用，未进行更改。请查看日志。')
        results=[]
        for spec in config['services']:
            owners=listeners()
            pids={owners[p] for p in spec['ports'] if p in owners}
            if len(pids)>1:raise RuntimeError(spec['name']+'的端口由多个程序占用，未进行更改')
            started=False;out=err=None
            if pids:
                pid=next(iter(pids))
                info=process_commands(pids).get(pid)
                if not same_command(info,config['python'],spec['args']):
                    raise RuntimeError(spec['name']+f'端口已被不同配置的进程占用（PID {pid}），未关闭该进程')
                emit('progress',spec['name']+'已经运行，正在检查……')
            else:
                emit('progress','正在开启'+spec['name']+'……')
                stamp=datetime.now().strftime('%Y%m%d_%H%M%S_%f')
                out=runtime/f"myhero_{spec['key']}.oneclick_{stamp}.stdout.log"
                err=runtime/f"myhero_{spec['key']}.oneclick_{stamp}.stderr.log"
                pid=launch(root,config['python'],spec['args'],out,err);started=True
            deadline=time.monotonic()+12
            while True:
                owners=listeners()
                if all(owners.get(p)==pid for p in spec['ports']) and healthy(spec):break
                if time.monotonic()>=deadline:
                    detail=err.read_text(encoding='utf-8',errors='replace')[-1800:] if err and err.exists() else ''
                    raise RuntimeError(spec['name']+'未通过启动检查。'+detail)
                time.sleep(.15)
            result=dict(key=spec['key'],name=spec['name'],pid=pid,ports=spec['ports'],
                        started=started,healthy=True,stdout_log=str(out) if out else None,
                        stderr_log=str(err) if err else None)
            results.append(result);emit('service',spec['name']+'已就绪',service=result)
        state_path=runtime/'myhero_gateway_state.json'
        state=json.loads(state_path.read_text(encoding='utf-8-sig')) if state_path.exists() else {}
        for result in results:
            prefix='' if result['key']=='gateway' else 'http_'
            state[prefix+'pid']=result['pid']
            for key in ('stdout_log','stderr_log'):
                if result[key]:state[prefix+key]=result[key]
            if result['key']=='gateway' and result['started']:
                state['started_at']=datetime.now().astimezone().isoformat()
        state.update(account_db=str(config['account']),client_dir=str(config['client'].parent),
                     executable=str(config['python']),gateway_script=str(root/'server/myhero_gateway.py'),
                     auto_start_installed=False,oneclick_launcher=True)
        write_json(state_path,state)
        result=dict(ready=True,services=results,client_executable=str(config['client']),
                    register_url=f"http://127.0.0.1:{config['services'][1]['ports'][0]}/register",
                    runtime_dir=str(runtime),account_db=str(config['account']))
        write_json(runtime/'myhero_oneclick.status.json',result)
        emit('ready','兼容服务已开启，可以进入游戏。',**result)
        return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace',type=Path,default=ROOT)
    parser.add_argument('--config',type=Path)
    parser.add_argument('--runtime-dir',type=Path)
    args=parser.parse_args();root=args.workspace.resolve()
    runtime=scoped(root,args.runtime_dir or root/'artifacts/runtime')
    try:
        ensure(root,scoped(root,args.config or root/'artifacts/runtime/myhero_restart_commands.json'),runtime)
        return 0
    except Exception as error:
        runtime.mkdir(parents=True,exist_ok=True)
        message=str(error)
        write_json(runtime/'myhero_oneclick.last_error.json',dict(error=message,at=datetime.now().astimezone().isoformat()))
        emit('error',message)
        return 1


if __name__=='__main__':raise SystemExit(main())
