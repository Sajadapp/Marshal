"""Derive Marshal brand assets from marshal-mark.svg (Pillow + NumPy + fontTools).

Development tools only; neither dependency ships with Marshal.
"""
from pathlib import Path
import io
import argparse
import ctypes
import json
import xml.etree.ElementTree as ET
import numpy as np
from fontTools.svgLib.path import parse_path
from fontTools.pens.basePen import BasePen
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / 'resources/branding'
def windows_dir():
    if hasattr(ctypes, 'windll'):
        buf=ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetWindowsDirectoryW(buf,len(buf)):
            return Path(buf.value)
    raise RuntimeError('Pass --font PATH to the installed Segoe UI Bold font on this platform.')
parser=argparse.ArgumentParser()
parser.add_argument('--font',type=Path,default=windows_dir()/'Fonts/segoeuib.ttf' if hasattr(ctypes,'windll') else None)
args=parser.parse_args()
if args.font is None or not args.font.is_file():
    raise SystemExit('Segoe UI Bold font not found; pass --font PATH explicitly.')
master = (BRAND / 'marshal-mark.svg').read_text(encoding='utf-8')
inner = master[master.index('>') + 1:master.rindex('</svg>')]
app = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256"><rect width="256" height="256" rx="52" fill="#061a35"/>' + inner + '</svg>\n'
(BRAND / 'marshal-app.svg').write_text(app, encoding='utf-8')
# Path-based wordmark: no runtime font dependency or bundled font file.
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.ttLib import TTFont
font = TTFont(str(args.font))
glyphs = font.getGlyphSet()
cmap = font.getBestCmap()
paths = []
advance = 0
for char in 'Marshal':
    name = cmap[ord(char)]
    pen = SVGPathPen(glyphs)
    glyphs[name].draw(pen)
    paths.append(f'<path transform="translate({advance} 0)" d="{pen.getCommands()}"/>')
    advance += font['hmtx'][name][0]
scale = 0.108
word = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1120 256">' + inner + '<g fill="#061a35" transform="translate(250 220) scale(' + str(scale) + ' -' + str(scale) + ')">' + ''.join(paths) + '</g></svg>\n'
(BRAND / 'marshal-wordmark.svg').write_text(word, encoding='utf-8')
class RasterPen(BasePen):
    def __init__(self, draw, scale, offset=(0, 0), flip=False):
        super().__init__(None); self.draw=draw; self.scale=scale; self.offset=offset; self.flip=flip; self.points=[]
    def point(self,p):
        return (p[0]*self.scale+self.offset[0],p[1]*self.scale*(-1 if self.flip else 1)+self.offset[1])
    def _moveTo(self,p): self.points=[p]; self.current=p
    def _lineTo(self,p): self.points.append(p); self.current=p
    def _curveToOne(self,a,b,c):
        p=self.current
        for i in range(1,33):
            t=i/32; u=1-t
            self.points.append((u**3*p[0]+3*u*u*t*a[0]+3*u*t*t*b[0]+t**3*c[0],u**3*p[1]+3*u*u*t*a[1]+3*u*t*t*b[1]+t**3*c[1]))
        self.current=c
    def _qCurveToOne(self,a,b):
        p=self.current
        for i in range(1,33):
            t=i/32; u=1-t; self.points.append((u*u*p[0]+2*u*t*a[0]+t*t*b[0],u*u*p[1]+2*u*t*a[1]+t*t*b[1]))
        self.current=b
    def _closePath(self):
        self.draw.polygon([self.point(p) for p in self.points],fill=255)
    def _endPath(self): self._closePath()
def render(svg, size):
    factor=4; n=size*factor; k=n/256
    image=Image.new('RGBA',(n,n))
    if '<rect' in svg:
        ImageDraw.Draw(image).rounded_rectangle((0,0,n-1,n-1),radius=52*k,fill='#061a35')
    tree=ET.fromstring(master)
    for path in tree.findall('{http://www.w3.org/2000/svg}path'):
        mask=Image.new('L',(n,n)); pen=RasterPen(ImageDraw.Draw(mask),k); parse_path(path.attrib['d'],pen)
        fill=path.attrib['fill']
        if fill.startswith('url'):
            gradient=next(g for g in tree.findall('.//{http://www.w3.org/2000/svg}linearGradient') if g.attrib['id']==fill[5:-1])
            stops=gradient.findall('{http://www.w3.org/2000/svg}stop')
            from PIL import ImageColor
            start,end=[ImageColor.getrgb(stop.attrib['stop-color']) for stop in stops]
            x1,y1,x2,y2=[float(gradient.attrib[a]) for a in ('x1','y1','x2','y2')]
            yy,xx=np.mgrid[:n,:n]/k
            t=np.clip(((xx-x1)*(x2-x1)+(yy-y1)*(y2-y1))/((x2-x1)**2+(y2-y1)**2),0,1)[...,None]
            arr=(np.array(start)*(1-t)+np.array(end)*t).astype('uint8')
            layer=Image.fromarray(arr).convert('RGBA')
        else: layer=Image.new('RGBA',(n,n),fill)
        image.paste(layer,(0,0),mask)
    return image.resize((size,size),Image.Resampling.LANCZOS)
for size in (16, 32, 48, 64, 128, 256, 512, 1024):
    render(master, size).save(BRAND / f'marshal-mark-{size}.png')
    icon = render(app, size)
    icon.save(BRAND / f'marshal-app-{size}.png')
    if size in (32, 256):
        (BRAND / f'marshal-app-{size}.rgba').write_bytes(icon.tobytes())
render(app, 256).save(BRAND / 'marshal.ico', sizes=[(s, s) for s in (16, 32, 48, 64, 128, 256)])
wordpng=Image.new('RGBA',(1770,384))
wordpng.alpha_composite(render(master,384),(0,0))
from PIL import ImageFont
ImageDraw.Draw(wordpng).text((450,315),'Marshal',font=ImageFont.truetype(str(args.font),340),fill='#061a35',anchor='ls')
wordpng.save(BRAND / 'marshal-wordmark.png')
render(app, 512).save(BRAND / 'marshal-github.png')
proof = Image.new('RGB', (500, 180), '#eef2f6')
d = ImageDraw.Draw(proof)
for x, size in ((24, 16), (100, 32), (200, 64), (330, 128)):
    icon = Image.open(BRAND / f'marshal-app-{size}.png')
    proof.paste(icon, (x, 20), icon)
    d.text((x, 155), f'{size}px', fill='#061a35')
proof.save(BRAND / 'small-size-proof.png')
print(json.dumps({p.name:p.stat().st_size for p in BRAND.iterdir() if p.is_file()}, indent=2))
