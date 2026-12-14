#!/usr/bin/env python3
"""Real shared runtime -> native operator router on a loopback TURN rejection."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'wgtw_runtime'))
from run_local_test import Actor,Harness,free_port,require


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--build-dir',required=True)
    parser.add_argument('--consumer',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    h=Harness(args.build_dir)
    try:
        # Coturn's default loopback-peer restriction gives a real authenticated
        # ChannelBind 403, a path the successful delivery fixtures never take.
        control=h.start_turn(allow_loopback=False)
        config=h.write_config('client',h.config('client',control))
        actor=Actor(h,'shared-channel-denied',[str(h.build/'wgtw_shared_runtime'),
                    'client','--config',str(config),'--integrated',
                    f'{free_port()}:{h.client_peer.getsockname()[1]}'])
        h.until(lambda:actor.has('lane_failed index=0 category=turn_channel code=403'),
                10,'precise TURN rejection missing')
        require(not actor.has('lane_media_ready'),'rejected TURN peer became media ready')
        h.no_delivery()
        actor.send('stop')
        h.until(lambda:actor.proc.poll() is not None,10,'shared shutdown deadline')
        for _ in range(4): h.pump(0.01)
        require(actor.proc.returncode==0,'shared shutdown failed')
        directory=h.path/'consumer'
        directory.mkdir(mode=0o700)
        result=subprocess.run([str(Path(args.consumer).resolve()),str(directory)],
            input='\n'.join(actor.lines)+'\n',capture_output=True,text=True,timeout=5)
        require(result.returncode==0,'native operator rejected actual shared output: '+result.stderr.strip())
        # Parser strictness remains: dependency chatter must still be rejected.
        negative=subprocess.run([str(Path(args.consumer).resolve()),str(directory)],
            input='ERR | synthetic dependency chatter\n',capture_output=True,text=True,timeout=5)
        require(negative.returncode!=0 and 'invalid shared runtime record' in negative.stderr,
                'native operator accepted a non-protocol line')
        print('PASS: authenticated TURN 403, actual shared records accepted by native operator, '
              'no false readiness/delivery, clean drain; foreign output still rejected')
        return 0
    except Exception as error:
        print('FAIL:',error)
        print('evidence:',h.path)
        return 1
    finally:
        h.close()


if __name__=='__main__':
    raise SystemExit(main())
