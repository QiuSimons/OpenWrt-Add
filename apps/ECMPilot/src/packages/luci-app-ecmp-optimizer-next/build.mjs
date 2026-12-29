import { build, transform } from 'esbuild'
import { parse, compileScript } from '@vue/compiler-sfc'
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs'
import { createHash } from 'node:crypto'
const read = (f) => readFileSync(f, 'utf8')
const result = await build({
  entryPoints: ['src/main.js'],
  write: false,
  metafile: true,
  bundle: true,
  minify: true,
  format: 'iife',
  globalName: 'ECMPNext',
  target: 'es2020',
  charset: 'utf8',
  legalComments: 'inline',
  define: {
    'process.env.NODE_ENV': '"production"',
    __VUE_OPTIONS_API__: 'true',
    __VUE_PROD_DEVTOOLS__: 'false',
    __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: 'false',
  },
  plugins: [
    {
      name: 'sfc',
      setup(b) {
        b.onLoad({ filter: /\.vue$/ }, ({ path }) => {
          const { descriptor, errors } = parse(read(path), { filename: path })
          if (errors.length) throw Error(errors.join('; '))
          return {
            contents: compileScript(descriptor, { id: 'ecmp-next', inlineTemplate: true }).content,
            loader: 'js',
          }
        })
      },
    },
  ],
})
const used = new Set(
  Object.keys(Object.values(result.metafile.outputs)[0].inputs)
    // esbuild resolves a linked dependency directory to its real path.
    .map((p) => p.match(/^(?:.*\/)?node_modules\/(?:@[^/]+\/)?[^/]+/)?.[0])
    .filter(Boolean),
)
if (!used.size) throw Error('No bundled dependencies found for license collection')
const notices = []
const supplements = JSON.parse(read('notices/sources.json'))
const included = new Set()
for (const path of [...used].sort()) {
  const { name, version } = JSON.parse(read(path + '/package.json'))
  const file = readdirSync(path).find((f) => /^licen[sc]e(\.md|\.txt)?$/i.test(f))
  const extra = supplements.filter((n) => n.package === name && n.version === version)
  if (!file && !extra.length) throw Error('Missing license for ' + name)
  notices.push(name + ' ' + version, file ? read(path + '/' + file) : extra[0].notice)
  for (const { notice, sha256 } of extra) {
    if (included.has(notice)) continue
    const body = read('notices/' + notice)
    if (createHash('sha256').update(body).digest('hex') !== sha256) throw Error(notice)
    notices.push(body)
    included.add(notice)
  }
}
const dir = 'dist/www/luci-static/resources'
mkdirSync(dir + '/ecmp', { recursive: true })
mkdirSync(dir + '/view', { recursive: true })
const hash = text => createHash('sha256').update(text).digest('hex').slice(0, 16)
const sources = ['style.css', 'targets.css', 'settings.css'].filter(name => readdirSync('src').includes(name))
const style = await transform(sources.map(name => read('src/' + name)).join('\n'), {
  loader: 'css', minify: true, charset: 'utf8',
})
const bundle = result.outputFiles[0].text
const jsId = hash(bundle), cssId = hash(style.code)
const entry = read('entry.js').replace('STYLE_HASH', cssId).replace('BUNDLE_HASH', jsId)
let view = read('../luci-app-ecmp-optimizer/files/www/luci-static/resources/view/ecmp-optimizer.js')
function replaceOnce(before, after) {
  if (view.split(before).length !== 2) throw new Error('经典版入口已变更，请核对接口')
  view = view.replace(before, () => after)
}
replaceOnce('class Panel {', entry + '\n\nclass Panel {')
const firstHelp = "widgets.guideButton('first', tr('首次配置', 'First target'))"
replaceOnce(firstHelp, 'setupButton(this), ' + firstHelp)
replaceOnce("select(tr('刷新间隔', 'Refresh interval'), intervals,", "button(tr('新版', 'New UI'), () => openNext(this), 'ghost'),\n\t\t\tselect(tr('刷新间隔', 'Refresh interval'), intervals,")
writeFileSync(dir + '/view/ecmp-optimizer.js', view)
writeFileSync(dir + '/ecmp/next-' + jsId + '.js', bundle)
writeFileSync(dir + '/ecmp/next-' + cssId + '.css', style.code)
writeFileSync(dir + '/ecmp/next-licenses.txt', notices.join('\n'))
writeFileSync('dist/assets.json', JSON.stringify({ jsId, cssId, sources }))
console.log('JS', Buffer.byteLength(bundle), 'CSS', Buffer.byteLength(style.code), sources.join(', '))
