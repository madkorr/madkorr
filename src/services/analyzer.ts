import { createHash } from 'node:crypto';
import { posix as path } from 'node:path';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type FindingDraft = {
  fingerprint: string; ruleId: string; category: string; severity: Severity; confidence: 'HIGH' | 'MEDIUM';
  title: string; message: string; remediation: string; filePath: string | null; startLine: number | null;
  endLine: number | null; referenceUrl: string | null;
};
export type SourceFile = { path: string; text: string };
type PackageVersion = { name: string; version: string; ecosystem: string; filePath: string };

const extensions = new Set(['.js','.jsx','.mjs','.cjs','.ts','.tsx','.mts','.cts','.py','.go','.rs','.java','.kt','.rb','.php','.cs','.c','.h','.cc','.cpp','.hpp','.swift','.scala','.sh']);
const ignoredSegments = new Set(['.git','node_modules','vendor','dist','build','coverage','target','generated','__generated__','third_party']);
export function isSourcePath(filePath: string) {
  const parts = filePath.split('/');
  return !parts.some(part => ignoredSegments.has(part)) && extensions.has(path.extname(filePath).toLowerCase()) && !/\.(min|bundle)\./i.test(filePath);
}

function lineAt(text: string, index: number) { let line = 1; for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++; return line; }
function fingerprint(ruleId: string, filePath: string | null, line: number | null, identity: string) {
  return createHash('sha256').update(`${ruleId}:${filePath ?? ''}:${line ?? ''}:${identity}`).digest('hex').slice(0, 40);
}
function finding(input: Omit<FindingDraft, 'fingerprint'> & { identity?: string }): FindingDraft {
  const { identity, ...rest } = input;
  return { ...rest, fingerprint: fingerprint(rest.ruleId, rest.filePath, rest.startLine, identity ?? rest.title) };
}

const rules = [
  { id:'security.aws-key', category:'Security', severity:'CRITICAL', title:'AWS access key in source', pattern:/\bAKIA[0-9A-Z]{16}\b/g, message:'A credential-shaped AWS access key appears in this file. Anyone who can read the repository may be able to use it.', remediation:'Revoke or rotate the key in AWS, move secrets into a managed secret store, and add this file pattern to secret scanning.' },
  { id:'security.private-key', category:'Security', severity:'CRITICAL', title:'Private key in source', pattern:/-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, message:'A private key block is committed in source. Treat the key as compromised.', remediation:'Revoke the key, create a replacement outside the repository, and load it from a secret manager at runtime.' },
  { id:'security.github-token', category:'Security', severity:'CRITICAL', title:'GitHub token in source', pattern:/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, message:'A GitHub token-shaped value appears in source. Repository readers may be able to use it.', remediation:'Revoke the token in GitHub, replace it with a short-lived least-privilege credential, and remove it from repository history.' },
  { id:'security.hardcoded-secret', category:'Security', severity:'HIGH', title:'Possible hard-coded secret', pattern:/\b(?:password|passwd|client_secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*["'`](?!\s*(?:process\.env|os\.environ|env\(|\$\{|\*+|example|changeme|test|dummy|<|your_))[A-Za-z0-9_\/+\.=-]{12,}["'`]/gi, message:'A credential-like assignment contains a literal value. This may be a committed secret.', remediation:'Move the value to an environment variable or secret manager. Rotate it if it has ever been used outside a local test.' },
  { id:'security.tls-verification-disabled', category:'Security', severity:'HIGH', title:'TLS certificate verification disabled', pattern:/\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)/gi, message:'TLS certificate verification is disabled, which can allow a man-in-the-middle to intercept traffic.', remediation:'Restore certificate verification. For local certificates, trust the development CA instead of disabling TLS checks.' },
  { id:'security.shell-true', category:'Security', severity:'HIGH', title:'Shell execution enabled', pattern:/\b(?:subprocess\.(?:run|Popen|call|check_output)|execFile)\s*\([\s\S]{0,240}?\bshell\s*=\s*True/gi, message:'A process is started through a shell. If any part of the command contains user input, this can become command injection.', remediation:'Pass an argument array directly to the process API and keep shell execution disabled. Validate and allowlist user-controlled arguments.' },
  { id:'security.unsafe-deserialization', category:'Security', severity:'HIGH', title:'Unsafe deserialization', pattern:/\bpickle\.loads?\s*\(/g, message:'Pickle can execute code while loading data. Loading untrusted or tampered data can execute attacker-controlled code.', remediation:'Use a safe, data-only serialization format such as JSON, or authenticate and tightly control the serialized input.' },
  { id:'security.sql-interpolation', category:'Security', severity:'HIGH', title:'SQL query may include interpolated input', pattern:/\$queryRawUnsafe\s*\(|(?:\.query|\.execute)\s*\(\s*`[^`]*\$\{/g, message:'This query uses an unsafe API or interpolated SQL. User-controlled values can change the query structure.', remediation:'Use parameterized queries or the ORM’s tagged-template query API. Keep identifiers allowlisted because parameters cannot bind table or column names.' },
  { id:'security.python-sql-format', category:'Security', severity:'HIGH', title:'Formatted SQL execution', pattern:/\.execute\s*\(\s*f["']/gi, message:'An f-string is passed to a database execute call. Interpolated input can alter SQL structure.', remediation:'Use the database driver’s parameter placeholders and pass values separately from the SQL statement.' },
  { id:'security.eval', category:'Security', severity:'HIGH', title:'Dynamic code evaluation', pattern:/\beval\s*\(/g, message:'Dynamic evaluation executes text as code. If the input is influenced by a user, this can become arbitrary code execution.', remediation:'Replace evaluation with explicit parsing and a narrow allowlist of supported operations.' },
  { id:'security.yaml-load', category:'Security', severity:'MEDIUM', title:'YAML loaded with a permissive parser', pattern:/\byaml\.load\s*\(/g, message:'Some YAML loaders construct arbitrary objects when loading data. This is unsafe for untrusted input.', remediation:'Use a safe loader such as `yaml.safe_load` or the library’s safe loader class, and validate the resulting shape.' },
  { id:'security.unsafe-html', category:'Security', severity:'MEDIUM', title:'HTML inserted without visible sanitization', pattern:/(?:dangerouslySetInnerHTML|\.innerHTML\s*=|insertAdjacentHTML\s*\()/g, message:'HTML is inserted directly into the page. Untrusted data here can create cross-site scripting (XSS).', remediation:'Prefer text APIs or framework escaping. If HTML is required, sanitize it with a maintained allowlist-based sanitizer before insertion.' },
  { id:'quality.empty-catch', category:'Reliability', severity:'MEDIUM', title:'Error is swallowed', pattern:/catch\s*\([^)]*\)\s*\{\s*\}/g, message:'The catch block discards the error. Failures can disappear without a useful signal or recovery.', remediation:'Handle the expected failure explicitly, add safe context to structured logs, or rethrow the error.' },
  { id:'quality.broad-python-except', category:'Reliability', severity:'LOW', title:'Bare exception handler', pattern:/except\s*:/g, message:'This handler catches every exception, including failures the code may not know how to recover from.', remediation:'Catch the specific exception types expected here and allow unexpected failures to surface.' },
  { id:'quality.ts-ignore', category:'Maintainability', severity:'LOW', title:'Type checking suppressed', pattern:/@ts-ignore\b/g, message:'This line opts out of TypeScript checking, so later mistakes on the line can go unnoticed.', remediation:'Prefer `@ts-expect-error` with a short reason, or correct the type so the suppression can be removed.' },
  { id:'quality.console-log', category:'Observability', severity:'INFO', title:'Debug logging in application code', pattern:/\bconsole\.log\s*\(/g, message:'Raw console logging may omit request context and can expose values when deployed.', remediation:'Use the application logger with structured fields, and avoid logging credentials or personal data.' },
  { id:'concurrency.async-interval', category:'Concurrency', severity:'MEDIUM', title:'Async work can overlap on an interval', pattern:/setInterval\s*\(\s*async\b/g, message:'An interval does not wait for its async callback to finish. Slow work can overlap with the next tick and race over shared state.', remediation:'Schedule the next run only after the current one completes, or add an explicit in-flight guard and cancellation on shutdown.' },
  { id:'concurrency.unbounded-promise-all', category:'Performance', severity:'LOW', title:'Potentially unbounded concurrent work', pattern:/Promise\.all\s*\(\s*\w+\.map\s*\(/g, message:'This starts one promise for every item at once. Large or user-controlled collections can exhaust sockets, memory, or downstream capacity.', remediation:'Process work in bounded batches with a concurrency limit, and cap the input size.' }
] as const;

export function analyzeSource(files: SourceFile[], allPaths: string[]): FindingDraft[] {
  const findings: FindingDraft[] = [];
  let testFiles = 0;
  for (const filePath of allPaths) if (/(^|\/)(?:__tests__|tests?|spec)(\/|$)|\.(?:test|spec)\.[cm]?[jt]sx?$|_test\.go$|Test\.java$/i.test(filePath)) testFiles++;
  for (const file of files) {
    for (const rule of rules) {
      const matcher = new RegExp(rule.pattern.source, rule.pattern.flags);
      let match: RegExpExecArray | null; let count = 0;
      while ((match = matcher.exec(file.text)) && count < 20) {
        const line = lineAt(file.text, match.index); count++;
        findings.push(finding({ ruleId:rule.id, category:rule.category, severity:rule.severity, confidence:rule.severity==='INFO'||rule.severity==='LOW'?'MEDIUM':'HIGH', title:rule.title, message:rule.message, remediation:rule.remediation, filePath:file.path, startLine:line, endLine:line, referenceUrl:null, identity:`${match[0].slice(0,24)}:${count}` }));
        if (matcher.lastIndex === match.index) matcher.lastIndex++;
      }
    }
    const lines = file.text.split('\n');
    if (lines.length > 800) findings.push(finding({ ruleId:'maintainability.large-file',category:'Maintainability',severity:'MEDIUM',confidence:'MEDIUM',title:'Large source file',message:`This file has ${lines.length} lines. Large modules are harder to understand and make unrelated changes more likely to collide.`,remediation:'Split the file by responsibility and keep related behavior behind small, explicit interfaces.',filePath:file.path,startLine:1,endLine:lines.length,referenceUrl:null }));
    if (/\.(?:ts|tsx)$/.test(file.path)) {
      const anyMatches = [...file.text.matchAll(/:\s*any\b|\bas\s+any\b/g)];
      if (anyMatches.length >= 12) findings.push(finding({ruleId:'maintainability.excess-any',category:'Maintainability',severity:'LOW',confidence:'MEDIUM',title:'Many TypeScript type escapes',message:`This file contains ${anyMatches.length} explicit any escapes, reducing the compiler’s ability to catch mistakes.`,remediation:'Replace the broad types with domain types or unknown plus runtime narrowing.',filePath:file.path,startLine:lineAt(file.text,anyMatches[0]!.index!),endLine:null,referenceUrl:null}));
    }
  }
  if (!testFiles && files.length) findings.push(finding({ruleId:'testing.no-tests-detected',category:'Testing',severity:'LOW',confidence:'MEDIUM',title:'No automated test files detected',message:'The repository tree contains no files matching common test naming conventions. This can make regressions and production-only failures harder to catch.',remediation:'Add focused tests around critical business rules, edge cases, and the failure paths that matter most. Confirm the project’s test naming convention before treating this as a gap.',filePath:null,startLine:null,endLine:null,referenceUrl:null}));
  findings.push(...analyzeModuleGraph(files));
  return deduplicate(findings);
}

function analyzeModuleGraph(files: SourceFile[]): FindingDraft[] {
  const paths = new Set(files.map(f=>f.path)); const graph = new Map<string,string[]>();
  for (const file of files) {
    if (!/\.[cm]?[jt]sx?$/.test(file.path)) continue;
    const targets: string[] = [];
    const re = /(?:from\s*|require\s*\(\s*)["'](\.[^"']+)["']/g; let match: RegExpExecArray | null;
    while ((match=re.exec(file.text))) {
      const target=path.normalize(path.join(path.dirname(file.path),match[1]!));
      const candidates=[target,...['.ts','.tsx','.js','.jsx','.mjs','.cjs'].map(ext=>`${target}${ext}`),...['index.ts','index.tsx','index.js'].map(name=>path.join(target,name))];
      const resolved=candidates.find(c=>paths.has(c)); if(resolved)targets.push(resolved);
    }
    graph.set(file.path,[...new Set(targets)]);
  }
  const out:FindingDraft[]=[];
  for(const [file,targets] of graph)if(targets.length>20)out.push(finding({ruleId:'architecture.high-fanout',category:'Architecture',severity:'MEDIUM',confidence:'MEDIUM',title:'Module depends on many local modules',message:`This module imports ${targets.length} local files, which can indicate tight coupling and make changes harder to isolate.`,remediation:'Group cohesive behavior behind a small interface and move unrelated responsibilities into separate modules.',filePath:file,startLine:1,endLine:null,referenceUrl:null}));
  const done=new Set<string>(),stack:string[]=[],active=new Set<string>(),cycles=new Set<string>();
  const visit=(node:string,depth:number)=>{if(depth>100||done.has(node))return;if(active.has(node)){const start=stack.indexOf(node);const members=stack.slice(start);if(members.length>1)cycles.add([...members].sort().join('|'));return}active.add(node);stack.push(node);for(const next of graph.get(node)||[])visit(next,depth+1);stack.pop();active.delete(node);done.add(node)};
  for(const file of graph.keys())visit(file,0);
  for(const cycle of cycles){const filesInCycle=cycle.split('|');out.push(finding({ruleId:'architecture.circular-imports',category:'Architecture',severity:'MEDIUM',confidence:'MEDIUM',title:'Circular module dependency',message:`${filesInCycle.length} modules import each other in a cycle. Initialization order and changes across the cycle can produce fragile behavior.`,remediation:'Move shared types or behavior into a lower-level module, then keep dependencies flowing in one direction.',filePath:filesInCycle[0]!,startLine:null,endLine:null,referenceUrl:null,identity:cycle}));}
  return out;
}

function deduplicate(findings: FindingDraft[]) { const map=new Map<string,FindingDraft>();for(const item of findings)map.set(item.fingerprint,item);return [...map.values()]; }

export function parseLockfile(filePath:string,text:string):PackageVersion[]{
  const out:PackageVersion[]=[];
  try {
    if(filePath.endsWith('package-lock.json')||filePath.endsWith('npm-shrinkwrap.json')){
      const data=JSON.parse(text);
      if(data.packages&&typeof data.packages==='object')for(const [key,value] of Object.entries<any>(data.packages)){if(!key.includes('node_modules/')||!value?.version)continue;const name=String(value.name||key.slice(key.lastIndexOf('node_modules/')+13));if(name&&value.version)out.push({name,version:String(value.version),ecosystem:'npm',filePath});}
      else {const walk=(dependencies:any)=>{for(const [name,entry] of Object.entries<any>(dependencies||{})){if(entry?.version)out.push({name,version:String(entry.version),ecosystem:'npm',filePath});walk(entry?.dependencies)}};walk(data.dependencies)}
    } else if(/requirements(?:\.txt)?$/.test(filePath)) {
      for(const line of text.split('\n')){const match=line.trim().match(/^([A-Za-z0-9_.-]+)\s*===?\s*([A-Za-z0-9_.+!-]+)\s*(?:#.*)?$/);if(match)out.push({name:match[1]!,version:match[2]!,ecosystem:'PyPI',filePath});}
    } else if(filePath.endsWith('go.sum')) {
      for(const line of text.split('\n')){const [name,rawVersion]=line.trim().split(/\s+/);if(name&&rawVersion){const version=rawVersion.replace(/\/go\.mod$/,'');if(/^v\d/.test(version))out.push({name,version,ecosystem:'Go',filePath});}}
    } else if(filePath.endsWith('Cargo.lock')) {
      for(const block of text.split(/\[\[package\]\]/).slice(1)){const name=block.match(/^name\s*=\s*["']([^"']+)["']/m)?.[1];const version=block.match(/^version\s*=\s*["']([^"']+)["']/m)?.[1];if(name&&version)out.push({name,version,ecosystem:'crates.io',filePath});}
    } else if(filePath.endsWith('composer.lock')) {
      const data=JSON.parse(text);for(const pkg of [...(data.packages||[]),...(data['packages-dev']||[])])if(pkg.name&&pkg.version)out.push({name:pkg.name,version:String(pkg.version).replace(/^v/,''),ecosystem:'Packagist',filePath});
    }
  } catch { return []; }
  const unique=new Map<string,PackageVersion>();for(const pkg of out)if(pkg.version&&!pkg.version.includes('*'))unique.set(`${pkg.ecosystem}:${pkg.name}@${pkg.version}`,pkg);return [...unique.values()].slice(0,500);
}

export async function checkDependencies(packages:PackageVersion[]):Promise<FindingDraft[]>{
  if(!packages.length)return [];
  const findings:FindingDraft[]=[];
  for(let offset=0;offset<packages.length;offset+=100){
    const chunk=packages.slice(offset,offset+100);
    const response=await fetch('https://api.osv.dev/v1/querybatch',{method:'POST',signal:AbortSignal.timeout(20_000),headers:{'content-type':'application/json'},body:JSON.stringify({queries:chunk.map(p=>({package:{name:p.name,ecosystem:p.ecosystem},version:p.version}))})});
    if(!response.ok)throw new Error(`Dependency advisory service returned ${response.status}`);
    const result=await response.json() as {results?:Array<{vulns?:Array<{id:string}>}>};
    for(let i=0;i<chunk.length;i++){const pkg=chunk[i]!;for(const vuln of result.results?.[i]?.vulns||[]){if(findings.length>=200)break;findings.push(finding({ruleId:'dependency.known-vulnerability',category:'Dependencies',severity:'MEDIUM',confidence:'HIGH',title:`Known vulnerability ${vuln.id}`,message:`OSV lists ${pkg.name}@${pkg.version} as affected by ${vuln.id}.`,remediation:`Review the advisory and update ${pkg.name} to a version outside its affected range, then regenerate and commit the lockfile.`,filePath:pkg.filePath,startLine:null,endLine:null,referenceUrl:`https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,identity:`${pkg.ecosystem}:${pkg.name}@${pkg.version}:${vuln.id}`}));}}
  }
  return findings;
}
