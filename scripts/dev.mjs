// `bun run dev`: the Go server and the renderer together, Go restarted
// when its source changes. Ctrl-C stops both.
import { spawn } from 'node:child_process'
import { watch } from 'node:fs'

const children = new Set()

function run(command, args, label) {
  const child = spawn(command, args, { stdio: 'inherit', env: process.env })
  child.label = label
  children.add(child)
  child.on('exit', () => children.delete(child))

  return child
}

let go = run('go', ['run', '.'], 'go')
let timer

// Everything but the frontend, build output and the database.
const ignored = /^(node_modules|resources|public|\.output|\.rsc-kit|database\/.*\.sqlite)/

watch('.', { recursive: true }, (_event, file) => {
  if (!file || !file.endsWith('.go') || ignored.test(file)) return

  clearTimeout(timer)
  timer = setTimeout(() => {
    console.log(`\n[dev] ${file} changed: restarting Go\n`)
    go.once('exit', () => { go = run('go', ['run', '.'], 'go') })
    go.kill('SIGTERM')
  }, 150)
})

run('vite', [], 'vite').on('exit', (code) => stop(code ?? 0))

function stop(code) {
  for (const child of children) child.kill('SIGTERM')
  process.exit(code)
}

process.on('SIGINT', () => stop(0))
process.on('SIGTERM', () => stop(0))
