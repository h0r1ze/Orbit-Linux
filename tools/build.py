"""Create the tracked integrity manifest and, optionally, a signed ZIP outside the tree."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import zipfile

ROOT=Path(__file__).resolve().parents[1]
MANIFEST=ROOT/'packaging/files.sha256'
ARCHIVE='Orbit-Linux-Server.zip'


def checksum(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()+'  '+file.name+'\n'


def manifest():
    files=[ROOT/name for name in ('README.md','start.sh','deploy-server.sh')]
    for directory in ('app','docs','examples','packaging','tests','tools'):
        for p in (ROOT/directory).rglob('*'):
            if p==MANIFEST or '__pycache__' in p.parts or p.suffix=='.pyc' or p.is_dir():
                continue
            if p.is_symlink() or (p.suffix not in ('.py','.sh','.js','.css','.txt','.html','.md','.png','.svg',
                    '.pub','.service','.desktop','.whl','.conf','.csv') and p.name!='VERSION'):
                raise ValueError('Unexpected file '+str(p))
            files.append(p)
    MANIFEST.write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(ROOT).as_posix()+'\n'
                                for p in sorted(files)),encoding='ascii')
    return files+[MANIFEST]


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--out',type=Path)
    parser.add_argument('--key',type=Path)
    args=parser.parse_args()
    files=manifest()
    if not args.out:
        return
    out=args.out.resolve()
    if ROOT in out.parents or out==ROOT or not args.key or ROOT in args.key.resolve().parents:
        parser.error('Choose an output directory and signing key outside the repository.')
    out.mkdir(parents=True,exist_ok=True)
    package=out/ARCHIVE
    with zipfile.ZipFile(package,'w',compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(files):
            z.write(path,'Orbit/'+path.relative_to(ROOT).as_posix())
    sig=out/(ARCHIVE+'.sig')
    subprocess.run(['openssl','dgst','-sha256','-sign',args.key,'-out',sig,package],check=True)
    subprocess.run(['openssl','dgst','-sha256','-verify',ROOT/'app/release.pub','-signature',sig,package],check=True)
    shutil.copyfile(ROOT/'app/collect.py',out/'collect.py')
    launcher=out/'NodeHarbor.py'
    source=(ROOT/'tools/launcher.py').read_text()
    launcher.write_text(source.replace("'@PUBLIC_KEY@'",repr((ROOT/'app/release.pub').read_text()))
                        .replace('@VERSION@',(ROOT/'app/VERSION').read_text().strip()))
    launcher_sig=out/'NodeHarbor.py.sig'
    subprocess.run(['openssl','dgst','-sha256','-sign',args.key,'-out',launcher_sig,launcher],check=True)
    (out/'SHA256SUMS').write_text(''.join(map(checksum,(package,sig,out/'collect.py',launcher,launcher_sig))))


if __name__=='__main__':
    main()
