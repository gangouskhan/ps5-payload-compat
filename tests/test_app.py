#!/usr/bin/env python3
"""Scanner rejection cases and real HTTP backup/replace/restore transactions."""
import hashlib
import json
import os
from pathlib import Path
import random
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

ROOT=Path(__file__).resolve().parent.parent
BIN=Path(os.environ.get('COMPAT_BIN',ROOT/'build/payload-compat-host')).resolve()
RULES=json.loads((ROOT/'generated/rules.json').read_text())
FIRMWARES=['14.00','14.10','14.20','14.22','14.23','14.40','14.42']

def firmware_code(name):return int(name.replace('.',''),16)<<16


def fixture(rule=0,patched=False,executable=True):
    r=RULES[rule]
    code=bytes.fromhex(r['after' if patched else 'before'])
    blob=bytearray(0x1000+len(code))
    ident=b'\x7fELF\x02\x01\x01'+b'\0'*9
    struct.pack_into('<16sHHIQQQIHHHHHH',blob,0,ident,3,62,1,0x401000,64,0,0,64,56,1,0,0,0)
    struct.pack_into('<IIQQQQQQ',blob,64,1,5 if executable else 4,0,0x400000,0x400000,len(blob),len(blob),0x1000)
    blob[0x1000:]=code
    return blob


class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(prefix='payload-compat-test-')
        cls.root=Path(cls.temp.name)
        cls.storage=cls.root/'state'
        cls.logs=(cls.root/'server.log').open('w+')
        with socket.socket() as s:s.bind(('127.0.0.1',0));cls.port=s.getsockname()[1]
        cls.base=f'http://127.0.0.1:{cls.port}'
        cls.proc=subprocess.Popen([str(BIN),'--test-firmware','14.42','--serve','--data-root',str(cls.storage),'--browse-root',str(cls.root),'--port',str(cls.port)],stdout=cls.logs,stderr=cls.logs)
        for _ in range(100):
            try:
                with urllib.request.urlopen(cls.base,timeout=.3) as r:html=r.read().decode()
                cls.token=re.search(r'name="compat-token" content="([0-9a-f]{64})"',html).group(1)
                break
            except (OSError,AttributeError):time.sleep(.05)
        else:
            cls.proc.terminate();cls.proc.wait();cls.logs.seek(0);raise RuntimeError(cls.logs.read())

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate();cls.proc.wait(timeout=8)
        cls.logs.flush();cls.logs.seek(0);text=cls.logs.read();cls.logs.close()
        cls.temp.cleanup()
        if 'ERROR: AddressSanitizer' in text or 'runtime error:' in text or 'LeakSanitizer' in text:raise AssertionError(text)

    def request(self,path,values=None,token=True,headers=None):
        h=headers.copy() if headers else {}
        if values is not None:
            if token:h['X-Compat-Token']=self.token
            h['Content-Type']='application/x-www-form-urlencoded'
            data=urllib.parse.urlencode(values).encode()
        else:data=None
        try:
            with urllib.request.urlopen(urllib.request.Request(self.base+path,data=data,headers=h),timeout=8) as r:
                return r.status,r.read(),r.headers
        except urllib.error.HTTPError as e:
            result=e.code,e.read(),e.headers
            e.close()
            return result

    def api(self,path,values=None):
        code,data,_=self.request(path,values)
        self.assertEqual(code,200,data)
        return json.loads(data)

    def make(self,name,blob=None):
        p=self.root/name;p.write_bytes(fixture() if blob is None else blob);return p

    def scan(self,p):return self.api('/api/scan',{'path':str(p)})

    def convert(self,p):
        s=self.scan(p)
        return self.api('/api/convert',{'path':str(p),'sha256':s['sha256']})

    def test_01_scanner_and_stripped_elf(self):
        p=self.make('stripped.elf')
        s=self.scan(p)
        self.assertEqual(s['status'],'convertible')
        self.assertEqual(s['changed_bytes'],11)
        self.assertEqual(s['runtime_offset'],4096)
        self.assertEqual(s['sha256'],hashlib.sha256(p.read_bytes()).hexdigest())

    def test_02_already_patched(self):
        self.assertEqual(self.scan(self.make('patched.elf',fixture(patched=True)))['status'],'compatible')

    def test_03_native_sdk(self):
        self.assertEqual(self.scan(self.make('modern.elf',fixture(rule=1)))['status'],'compatible')

    def test_04_wrong_arch_and_truncation(self):
        for i,blob in enumerate([b'',b'\x7fELF',fixture()[:70],bytearray(fixture())]):
            if i==3:struct.pack_into('<H',blob,18,183)
            self.assertEqual(self.scan(self.make(f'bad-{i}.elf',blob))['status'],'invalid')

    def test_05_malformed_offsets(self):
        blob=fixture();struct.pack_into('<Q',blob,32,0xfffffffffffffff0)
        self.assertEqual(self.scan(self.make('bad-phoff.elf',blob))['status'],'invalid')
        blob=fixture();struct.pack_into('<Q',blob,64+8,0xffffffffffffffff)
        self.assertEqual(self.scan(self.make('bad-segment.elf',blob))['status'],'invalid')

    def test_06_nonexecutable_signature(self):
        blob=fixture(executable=False)
        self.assertEqual(self.scan(self.make('data-only.elf',blob))['status'],'invalid')

    def test_07_modified_instructions_and_profile(self):
        for n,at in enumerate([0,0x1e1,0x1e5,0xb91]):
            blob=fixture();blob[4096+at]^=1
            self.assertEqual(self.scan(self.make(f'changed-op-{n}.elf',blob))['status'],'unsupported')

    def test_08_bad_external_reference(self):
        blob=fixture();at=RULES[0]['refs'][0][0];struct.pack_into('<i',blob,4096+at,0x7fffffff)
        self.assertEqual(self.scan(self.make('bad-reference.elf',blob))['status'],'unsupported')

    def test_09_duplicate_runtime(self):
        blob=fixture();blob.extend(bytes.fromhex(RULES[0]['before']))
        struct.pack_into('<Q',blob,64+32,len(blob));struct.pack_into('<Q',blob,64+40,len(blob))
        self.assertEqual(self.scan(self.make('duplicate.elf',blob))['status'],'review')

    def test_10_embedded_helper(self):
        blob=fixture()+fixture(rule=1)
        self.assertEqual(self.scan(self.make('embedded.elf',blob))['status'],'review')

    def test_11_foreign_bytes_outside_runtime(self):
        blob=fixture();blob[512:519]=b'custom!'
        self.assertEqual(self.scan(self.make('different-app.elf',blob))['status'],'convertible')

    def test_12_copy_and_backup(self):
        p=self.make('copy.elf');original=p.read_bytes();job=self.convert(p)
        self.assertEqual(p.read_bytes(),original)
        self.assertEqual(Path(job['backup']).read_bytes(),original)
        output=Path(job['output']).read_bytes()
        self.assertEqual(len(output),len(original))
        self.assertEqual(sum(a!=b for a,b in zip(original,output)),11)
        allowed={4096+at+k for at,_,_ in RULES[0]['edits'] for k in range(4)}
        self.assertTrue({i for i,(a,b) in enumerate(zip(original,output)) if a!=b}<=allowed)
        self.assertEqual(self.scan(Path(job['output']))['status'],'compatible')
        self.assertEqual(self.convert(p)['id'],job['id'])
        self.assertFalse(job['tested'])

    def test_13_replace_and_restore(self):
        p=self.make('roundtrip.elf');p.chmod(0o751);original=p.read_bytes();job=self.convert(p)
        self.api('/api/replace',{'id':job['id']})
        self.assertEqual(p.read_bytes(),Path(job['output']).read_bytes())
        self.assertEqual(p.stat().st_mode&0o777,0o751)
        self.api('/api/restore',{'id':job['id']})
        self.assertEqual(p.read_bytes(),original)
        self.assertEqual(p.stat().st_mode&0o777,0o751)

    def test_14_stale_scan(self):
        p=self.make('stale.elf');s=self.scan(p);blob=p.read_bytes();p.write_bytes(blob+b'changed')
        code,_,_=self.request('/api/convert',{'path':str(p),'sha256':s['sha256']})
        self.assertEqual(code,409)

    def test_15_unrelated_changes_block_replacement(self):
        p=self.make('race.elf');job=self.convert(p);changed=p.read_bytes()+b'new';p.write_bytes(changed)
        for endpoint in ['replace','restore']:
            code,_,_=self.request('/api/'+endpoint,{'id':job['id']});self.assertEqual(code,409)
        self.assertEqual(p.read_bytes(),changed)

    def test_16_backup_corruption_blocks_replacement(self):
        p=self.make('corrupt.elf');job=self.convert(p);Path(job['backup']).write_bytes(b'bad')
        code,_,_=self.request('/api/replace',{'id':job['id']});self.assertEqual(code,409)
        self.assertEqual(p.read_bytes(),fixture())

    def test_17_symlinks_and_outside_root(self):
        p=self.make('real.elf');link=self.root/'link.elf';link.symlink_to(p)
        for path in [str(link),'/etc/passwd',str(self.root/'missing.elf')]:
            code,_,_=self.request('/api/scan',{'path':path});self.assertEqual(code,409)

    def test_18_token_origin_and_host(self):
        p=self.make('csrf.elf')
        code,_,_=self.request('/api/scan',{'path':str(p)},token=False);self.assertEqual(code,403)
        code,_,_=self.request('/api/scan',{'path':str(p)},headers={'Origin':'http://evil.example'});self.assertEqual(code,403)
        code,_,_=self.request('/api/status',headers={'Host':f'evil.example:{self.port}'});self.assertEqual(code,403)
        code,_,_=self.request('/api/scan',{'path':str(p)},headers={'Origin':self.base});self.assertEqual(code,200)

    def test_19_bad_ids_and_duplicate_form_keys(self):
        for bad in ['../etc/passwd','a'*63,'g'*64]:
            code,_,_=self.request('/api/restore',{'id':bad});self.assertEqual(code,409)
        request=urllib.request.Request(self.base+'/api/scan',data=b'path=/first&path=/second',headers={'X-Compat-Token':self.token})
        with self.assertRaises(urllib.error.HTTPError) as e:urllib.request.urlopen(request)
        self.assertEqual(e.exception.code,409)
        e.exception.close()

    def test_20_download_and_report(self):
        p=self.make('download.elf');job=self.convert(p)
        for kind,key in [('original','backup'),('converted','output')]:
            code,data,h=self.request('/download?'+urllib.parse.urlencode({'id':job['id'],'file':kind}))
            self.assertEqual(code,200);self.assertEqual(data,Path(job[key]).read_bytes());self.assertIn('attachment',h['Content-Disposition'])
        report=self.api('/download?'+urllib.parse.urlencode({'id':job['id'],'file':'report'}));self.assertEqual(report['id'],job['id'])

    def test_21_list_and_filename_html(self):
        p=self.make('<img onerror=bad>.elf')
        listing=self.api('/api/list?'+urllib.parse.urlencode({'path':str(self.root)}))
        self.assertTrue(any(e['name']==p.name for e in listing['entries']))
        code,html,h=self.request('/');self.assertEqual(code,200);self.assertIn(b'<title>Payload Compatibility',html);self.assertIn("script-src 'self'",h['Content-Security-Policy'])
        self.assertNotIn(b'{{TOKEN}}',html)

    def test_22_oversized_and_malformed_http(self):
        for headers in [f'Host: 127.0.0.1:{self.port}\r\nContent-Length: 999999999999999',f'Host: 127.0.0.1:{self.port}\r\nTransfer-Encoding: chunked',f'Host: 127.0.0.1:{self.port}\r\nContent-Length: 0\r\nContent-Length: 0']:
            with socket.create_connection(('127.0.0.1',self.port),timeout=3) as s:
                s.sendall(f'POST /api/scan HTTP/1.1\r\n{headers}\r\n\r\n'.encode());self.assertIn(b'400',s.recv(2048).split(b'\r\n')[0])

    def test_23_mutated_elf_headers(self):
        rng=random.Random(1442)
        for i in range(80):
            blob=fixture()
            for _ in range(5):blob[rng.randrange(128)]^=rng.randrange(1,256)
            result=self.scan(self.make(f'fuzz-{i}.elf',blob))
            self.assertIn(result['status'],['invalid','unsupported','convertible','review'])

    def test_24_real_independent_fixtures(self):
        workspace=Path(os.environ.get('COMPAT_FIXTURE_ROOT',ROOT.parent))
        cases=[('garlic-savemgr','garlic-savemgr-1.15-beta1-ha-userfix1.elf','eba2990a99ae3f6f456afd2263b78badf3510ae79c3dad85aa2ac4f2cddadf6a'),('torbox','torbox-ps5.elf','5aeb3910495dc187cf6087f2009f9e851c4237aaa9fd6e619d176843a8ce64b0')]
        found=0
        for slot,name,wanted in cases:
            src=workspace/'diagnostics/payloads-1442'/slot/'original'/name
            if not src.exists():continue
            found+=1;p=self.make('real-'+name,src.read_bytes());job=self.convert(p)
            self.assertEqual(hashlib.sha256(Path(job['output']).read_bytes()).hexdigest(),wanted)
        if not found:self.skipTest('Private independently linked payload fixtures are not bundled')

    def test_25_relaunch_reuses_server(self):
        r=subprocess.run([str(BIN),'--test-firmware','14.42','--data-root',str(self.storage),'--browse-root',str(self.root),'--port',str(self.port)],capture_output=True,text=True,timeout=8)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertIn('existing',r.stdout)
        self.assertEqual(self.api('/api/status')['app'],'payload-compat')

    def test_26_metadata_terminators_are_validated(self):
        p=self.make('metadata.elf');job=self.convert(p)
        meta=Path(job['backup']).parent/'record.bin'
        # Record starts with magic, version, mode, size, and the 1024-byte path.
        record=bytearray(meta.read_bytes());record[24+1024:24+1024+65]=b'x'*65;meta.write_bytes(record)
        code,_,_=self.request('/api/restore',{'id':job['id']});self.assertEqual(code,409)

    def test_27_archive_storage_is_not_replaced(self):
        p=self.make('protected.elf');job=self.convert(p)
        backup=Path(job['backup']);inside_job=self.convert(backup)
        code,_,_=self.request('/api/replace',{'id':inside_job['id']});self.assertEqual(code,409)
        self.assertEqual(backup.read_bytes(),p.read_bytes())


    def cli(self,fw,*args,ok=True):
        cmd=[str(BIN),'--data-root',str(self.storage),'--browse-root',str(self.root)]
        if fw is not None:cmd+=['--test-firmware',fw]
        r=subprocess.run(cmd+list(map(str,args)),capture_output=True,text=True,timeout=8)
        self.assertNotIn('runtime error:',r.stderr)
        self.assertNotIn('Sanitizer',r.stderr)
        if not ok:
            self.assertNotEqual(r.returncode,0,r.stdout)
            return r.stderr
        self.assertEqual(r.returncode,0,r.stderr)
        return json.loads(r.stdout)

    def test_28_automatic_status_and_no_web_override(self):
        status=self.api('/api/status')
        self.assertEqual(status['version'],'0.2.0')
        self.assertEqual(status['target'],'14.42')
        self.assertEqual(status['target_mode'],'automatic')
        self.assertEqual(status['supported_firmwares'],FIRMWARES)
        p=self.make('ignore-target-override.elf');s=self.scan(p)
        job=self.api('/api/convert',{'path':str(p),'sha256':s['sha256'],'target':'14.00','firmware':'14.00'})
        self.assertEqual(job['target'],'14.42')
        self.assertTrue(job['target_matches_console'])

    def test_29_firmware_conversion_matrix(self):
        for fw in FIRMWARES:
            with self.subTest(firmware=fw):
                p=self.make('matrix-'+fw+'.elf');p.chmod(0o751)
                original=p.read_bytes()
                scan=self.cli(fw,'--scan',p)
                self.assertEqual(scan['status'],'convertible')
                self.assertEqual(scan['target'],fw)
                job=self.cli(fw,'--convert',p,'--expect',scan['sha256'])
                self.assertEqual(job['target'],fw)
                self.assertTrue(job['target_matches_console'])
                self.assertEqual(Path(job['output']).name,'converted-fw'+fw.replace('.','')+'.elf')
                output=Path(job['output']).read_bytes()
                self.assertEqual(Path(job['backup']).read_bytes(),original)
                self.assertEqual(p.read_bytes(),original)
                expected=bytearray(original)
                for i,(at,before,after) in enumerate(RULES[0]['edits']):
                    struct.pack_into('<I',expected,4096+at,firmware_code(fw) if i==0 else after)
                self.assertEqual(output,expected)
                self.assertEqual(sum(a!=b for a,b in zip(output,original)),11)
                after=self.cli(fw,'--scan',job['output'])
                self.assertEqual(after['status'],'compatible')
                self.assertEqual(after['runtime_target'],fw)
                self.assertEqual(self.cli(fw,'--convert',p,'--expect',scan['sha256'])['id'],job['id'])
                other='14.00' if fw!='14.00' else '14.42'
                wrong=self.cli(other,'--scan',job['output'])
                self.assertEqual(wrong['status'],'review')
                self.assertEqual(wrong['runtime_target'],fw)
                self.assertIn('another firmware',self.cli(other,'--replace',job['id'],ok=False))
                self.cli(fw,'--replace',job['id'])
                self.assertEqual(p.read_bytes(),output)
                self.assertEqual(p.stat().st_mode&0o777,0o751)
                self.cli(other,'--restore',job['id'])
                self.assertEqual(p.read_bytes(),original)
                self.assertEqual(p.stat().st_mode&0o777,0o751)
                modern=self.make('native-'+fw+'.elf',fixture(rule=1))
                self.assertEqual(self.cli(fw,'--scan',modern)['status'],'compatible')

    def test_30_unknown_firmware_is_refused(self):
        p=self.make('unknown-firmware.elf')
        sha=hashlib.sha256(p.read_bytes()).hexdigest()
        for fw in [None,'13.60','14.41','14.99','15.00']:
            with self.subTest(firmware=fw):
                s=self.cli(fw,'--scan',p)
                self.assertEqual(s['status'],'unsupported_firmware')
                self.assertIsNone(s['target'])
                self.assertIn('not a supported',self.cli(fw,'--convert',p,'--expect',sha,ok=False))
        for bad in ['14.420','14.4','14.4x','0x1442']:
            self.cli(bad,'--scan',p,ok=False)
        blob=fixture(patched=True);struct.pack_into('<I',blob,4096+0x1e1,firmware_code('14.41'))
        self.assertEqual(self.scan(self.make('unverified-14.41.elf',blob))['status'],'unsupported')

    def test_31_backup_identity_includes_firmware(self):
        p=self.make('shared-source.elf');s=self.scan(p)
        a=self.cli('14.00','--convert',p,'--expect',s['sha256'])
        b=self.cli('14.42','--convert',p,'--expect',s['sha256'])
        self.assertNotEqual(a['id'],b['id'])
        self.assertNotEqual(a['output'],b['output'])
        self.assertEqual(Path(a['backup']).read_bytes(),Path(b['backup']).read_bytes())
        self.assertFalse(next(j for j in self.api('/api/jobs') if j['id']==a['id'])['target_matches_console'])
        code,_,_=self.request('/api/replace',{'id':a['id']});self.assertEqual(code,409)

    def test_32_version_010_backup_compatibility(self):
        p=self.make('old-version-backup.elf');p.chmod(0o751)
        original=p.read_bytes();output=fixture(patched=True)
        sha=hashlib.sha256(original).hexdigest();outsha=hashlib.sha256(output).hexdigest()
        job_id=hashlib.sha256((str(p)+'\n'+sha).encode()).hexdigest()
        folder=self.storage/'jobs'/job_id;folder.mkdir()
        (folder/'original.elf').write_bytes(original)
        (folder/'converted-fw1442.elf').write_bytes(output)
        record=struct.pack('<8sIIQ1024s65s65s128s6x',b'PC1442\0\0',1,0o751,len(original),str(p).encode(),sha.encode(),outsha.encode(),RULES[0]['name'].encode())
        (folder/'record.bin').write_bytes(record)
        job=next(j for j in self.api('/api/jobs') if j['id']==job_id)
        self.assertEqual(job['target'],'14.42')
        code,data,_=self.request('/download?'+urllib.parse.urlencode({'id':job_id,'file':'converted'}))
        self.assertEqual(code,200);self.assertEqual(data,output)
        self.api('/api/replace',{'id':job_id});self.assertEqual(p.read_bytes(),output)
        self.assertIn('another firmware',self.cli('14.00','--replace',job_id,ok=False))
        self.cli('14.00','--restore',job_id);self.assertEqual(p.read_bytes(),original)
        self.assertEqual((folder/'record.bin').read_bytes(),record)

    def test_33_metadata_target_is_bound_to_id(self):
        p=self.make('target-metadata.elf');job=self.convert(p)
        meta=Path(job['backup']).parent/'record.bin';record=bytearray(meta.read_bytes())
        # The v2 target uses four bytes in the old record's trailing padding.
        struct.pack_into('<I',record,1308,firmware_code('14.00'));meta.write_bytes(record)
        code,_,_=self.request('/api/replace',{'id':job['id']});self.assertEqual(code,409)
        self.assertEqual(p.read_bytes(),fixture())


    def test_34_old_server_requires_restart(self):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5)
            port=listener.getsockname()[1];errors=[]
            def old_server():
                try:
                    with listener.accept()[0] as client:
                        client.settimeout(5);client.recv(4096)
                        body=b'{"app":"payload-compat","version":"0.1.0"}'
                        client.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(body)).encode()+b'\r\nConnection: close\r\n\r\n'+body)
                except OSError as e:errors.append(str(e))
            worker=threading.Thread(target=old_server);worker.start()
            r=subprocess.run([str(BIN),'--test-firmware','14.42','--data-root',str(self.storage),'--port',str(port)],capture_output=True,text=True,timeout=8)
            worker.join(timeout=6)
            self.assertFalse(worker.is_alive());self.assertFalse(errors)
            self.assertNotEqual(r.returncode,0)
            self.assertIn('Restart the console',r.stderr)
            self.assertNotIn('Opened existing',r.stdout)


if __name__=='__main__':unittest.main(verbosity=2)
