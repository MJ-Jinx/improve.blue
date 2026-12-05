#!/usr/bin/env bash
# The workflow rules, checked on the parsed YAML of every .github/workflows/*.yml (and *.yaml).
#
#   workflows.test.sh              check .github/workflows, then run the self-test
#   workflows.test.sh --dir D      check the workflow files in D only
#   workflows.test.sh --self-test  run the checker over scripts/test/fixtures/workflows/*/ only
#
# Each fixture case is a directory of workflow files and an `expect` file naming the rules that
# must fire for it, exactly (empty for the good case). The checker fails closed: a file that does
# not parse, an empty file, a job with no steps or a key it does not know is a failure (W0).
#
# W0  structure: one YAML document; no anchors, aliases, tags, duplicate keys or yes/no/on/off;
#     only known keys at the top, job, step and checkout `with:` levels; every job has steps.
# W1  every `uses:` is one of the five pinned `owner/repo@sha # vX.Y.Z` lines, character for character.
# W2  no `run:` contains `${{`; expressions appear only under if/with/env/concurrency/outputs/
#     environment/runs-on.
# W3  every workflow has a top-level `permissions`.
# W4  every job has `runs-on: ubuntu-24.04`.
# W5  every actions/checkout has `persist-credentials: false`, except the `ssh-key` steps, which may
#     appear only in comment.yml job comment and accept.yml job record.
# W6  every trigger is one of the six policy events.
# W7  `environment: results` only in comment.yml/comment and accept.yml/record (and `github-pages`
#     only in site.yml/deploy); `secrets` only as those two jobs' checkout `ssh-key`.
# W8  submission.yml (and any pull_request_target workflow): no `secrets`, no `environment`, and no
#     permission other than `contents: read` (plus `actions: read` in its gate job).
# W9  no file contains pull_request.title, pull_request.body, head_commit.message, head.ref or
#     workflow_run.display_title.
# W10 actions/checkout never takes `repository:`; in a pull_request_target or workflow_run workflow it
#     checks out the default ref or `main` only (submission.yml's score job: the gate's `base` output).
# W11 permissions are a mapping of known scopes to read/write/none (never write-all); no top-level
#     write; a job-level write only in the jobs listed in WRITES below.
# W12 `continue-on-error` only as `true` on an actions/download-artifact step; never on a job or on a
#     step that runs anything.
# W13 the PR head's values (pull_request.head.*, github.head_ref, workflow_run.head_*) appear only
#     inside an `env:` block.
set -euo pipefail

HERE=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO=$(CDPATH='' cd -- "$HERE/../.." && pwd)
FIXTURES="$HERE/fixtures/workflows"

command -v ruby >/dev/null || {
  echo 'workflows.test.sh: ruby is required' >&2
  exit 2
}

CHECKER=$(
  cat <<'RUBY'
require 'yaml'

PINNED = [
  'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1',
  'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1',
  'actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c # v8.0.1',
  'actions/upload-pages-artifact@fc324d3547104276b827a68afc52ff2a11cc49c9 # v5.0.0',
  'actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346 # v5.0.1'
].freeze
EVENTS = %w[pull_request_target pull_request push workflow_run schedule workflow_dispatch].freeze
TOP_KEYS = %w[name run-name on permissions concurrency env jobs].freeze
JOB_KEYS = %w[name needs if runs-on environment timeout-minutes permissions outputs concurrency
              strategy env continue-on-error steps].freeze
STEP_KEYS = %w[id name if uses with run env shell working-directory timeout-minutes
               continue-on-error].freeze
CHECKOUT_WITH = %w[ref fetch-depth persist-credentials ssh-key repository].freeze
# Where `${{ }}` may appear: these keys, and everything beneath them.
EXPR_TOP = %w[concurrency env].freeze
EXPR_JOB = %w[if runs-on environment concurrency outputs env].freeze
EXPR_STEP = %w[if with env].freeze
PRIVILEGED = [%w[comment.yml comment], %w[accept.yml record]].freeze
DEPLOY_KEY = '${{ secrets.RESULTS_DEPLOY_KEY }}'.freeze
SCOPES = %w[actions attestations checks contents deployments discussions id-token issues models
            packages pages pull-requests repository-projects security-events statuses].freeze
# The only job-level write permissions, by [file, job].
WRITES = {
  %w[comment.yml comment] => %w[pull-requests],
  %w[accept.yml next] => %w[actions],
  %w[site.yml deploy] => %w[pages id-token]
}.freeze
UNTRUSTED_TEXT = ['pull_request.title', 'pull_request.body', 'head_commit.message', 'head.ref',
                  'workflow_run.display_title'].freeze
HEAD_VALUE = /pull_request\.head\b|github\.head_ref\b|workflow_run\.head_/.freeze

Fail = Struct.new(:rule, :file, :job, :step, :msg) do
  def to_s
    where = file.dup
    where << " job #{job}" if job
    where << " step #{step}" if step
    "#{rule} #{where}: #{msg}"
  end
end
Wf = Struct.new(:file, :text, :ast, :data)

# --- loading (W0 for anything that is not a plain, single YAML mapping) -------------------------

def load(path)
  file = File.basename(path)
  text = File.read(path)
  return [nil, [Fail.new('W0', file, nil, nil, 'empty file')]] if text.strip.empty?

  docs = Psych.parse_stream(text).children
  unless docs.size == 1
    return [nil, [Fail.new('W0', file, nil, nil, "#{docs.size} YAML documents, expected 1")]]
  end

  ast = docs[0].root
  bad = ast_problems(ast).map { |m| Fail.new('W0', file, nil, nil, m) }
  return [nil, bad] unless bad.empty?

  data = Psych.safe_load(text, aliases: false)
  return [nil, [Fail.new('W0', file, nil, nil, 'top level is not a mapping')]] unless data.is_a?(Hash)
  if data.key?(true) # Psych reads the key `on` as the boolean true
    if data.key?('on')
      return [nil, [Fail.new('W0', file, nil, nil, 'both `on` and `true` keys')]]
    end
    data = data.map { |k, v| [k == true ? 'on' : k, v] }.to_h
  end
  [Wf.new(file, text, ast, data), []]
rescue Psych::Exception, ArgumentError => e
  [nil, [Fail.new('W0', file, nil, nil, "does not parse: #{e.message.lines.first.to_s.strip}")]]
end

# YAML features the runner reads differently from Psych, or that hide a value: refuse them all.
def ast_problems(node, top = true)
  line = "line #{node.start_line + 1}"
  return ["#{line}: alias"] if node.is_a?(Psych::Nodes::Alias)

  out = []
  out << "#{line}: anchor &#{node.anchor}" if node.respond_to?(:anchor) && node.anchor
  out << "#{line}: tag #{node.tag}" if node.respond_to?(:tag) && node.tag
  case node
  when Psych::Nodes::Mapping
    seen = {}
    node.children.each_slice(2) do |k, v|
      unless k.is_a?(Psych::Nodes::Scalar)
        out << "#{line}: non-scalar key"
        next
      end
      out << "line #{k.start_line + 1}: duplicate key #{k.value}" if seen[k.value]
      out << "line #{k.start_line + 1}: merge key" if k.value == '<<'
      seen[k.value] = true
      out.concat(ast_problems(k, top && k.value == 'on'))
      out.concat(ast_problems(v, false))
    end
  when Psych::Nodes::Sequence
    node.children.each { |c| out.concat(ast_problems(c, false)) }
  when Psych::Nodes::Scalar
    if node.plain && node.value =~ /\A(yes|no|on|off)\z/i && !(top && node.value == 'on')
      out << "#{line}: unquoted #{node.value} (YAML 1.1 boolean; quote it)"
    end
  end
  out
end

# --- walking ------------------------------------------------------------------------------------

def jobs(wf)
  j = wf.data['jobs']
  j.is_a?(Hash) ? j.select { |_, v| v.is_a?(Hash) } : {}
end

def steps(job)
  s = job['steps']
  s.is_a?(Array) ? s.each_with_index.select { |st, _| st.is_a?(Hash) } : []
end

def step_label(step, i)
  label = (i + 1).to_s
  tag = step['id'] || step['name']
  tag ? "#{label} (#{tag})" : label
end

# Every string (keys and values) beneath `node`, with its key path.
def each_string(node, path = [], &blk)
  case node
  when Hash
    node.each do |k, v|
      blk.call(k.to_s, path) if k.is_a?(String)
      each_string(v, path + [k], &blk)
    end
  when Array then node.each_with_index { |v, i| each_string(v, path + [i], &blk) }
  when String then blk.call(node, path)
  end
end

def checkout?(step)
  step['uses'].is_a?(String) && step['uses'].downcase.start_with?('actions/checkout@')
end

def triggers(wf)
  on = wf.data['on']
  case on
  when String then [on]
  when Array then on
  when Hash then on.keys
  else []
  end
end

def ast_get(node, key)
  return nil unless node.is_a?(Psych::Nodes::Mapping)

  node.children.each_slice(2) { |k, v| return v if k.respond_to?(:value) && k.value == key.to_s }
  nil
end

# A string as the runner's expressions read it: lower case, ['x'] and ["x"] written as .x
def normal(s)
  s.downcase.gsub(/\[\s*['"]([^'"\]]*)['"]\s*\]/, '.\1')
end

# [job, step] that a key path points into (nil where it does not).
def where(path)
  return [nil, nil] unless path[0] == 'jobs'

  [path[1], path[2] == 'steps' && path[3].is_a?(Integer) ? (path[3] + 1).to_s : nil]
end

def in_env?(path)
  path[0] == 'env' || (path[0] == 'jobs' && path[2] == 'env') ||
    (path[0] == 'jobs' && path[2] == 'steps' && path[4] == 'env')
end

# --- the rules ----------------------------------------------------------------------------------

def w0_structure(wf)
  f = []
  add = ->(job, step, msg) { f << Fail.new('W0', wf.file, job, step, msg) }
  (wf.data.keys - TOP_KEYS).each { |k| add.call(nil, nil, "unknown top-level key #{k}") }
  add.call(nil, nil, 'no `on`') unless wf.data.key?('on')
  j = wf.data['jobs']
  unless j.is_a?(Hash) && !j.empty?
    add.call(nil, nil, 'no jobs')
    return f
  end
  if wf.data.key?('env') && !scalar_map?(wf.data['env'])
    add.call(nil, nil, '`env` is not a mapping of scalars')
  end
  j.each do |id, job|
    unless job.is_a?(Hash)
      add.call(id, nil, 'job is not a mapping')
      next
    end
    (job.keys - JOB_KEYS).each { |k| add.call(id, nil, "unknown job key #{k}") }
    add.call(id, nil, '`env` is not a mapping of scalars') if job.key?('env') && !scalar_map?(job['env'])
    s = job['steps']
    unless s.is_a?(Array) && !s.empty?
      add.call(id, nil, 'no steps')
      next
    end
    s.each_with_index do |step, i|
      unless step.is_a?(Hash)
        add.call(id, (i + 1).to_s, 'step is not a mapping')
        next
      end
      sl = step_label(step, i)
      (step.keys - STEP_KEYS).each { |k| add.call(id, sl, "unknown step key #{k}") }
      unless step.key?('uses') ^ step.key?('run')
        add.call(id, sl, 'a step has exactly one of `uses` and `run`')
      end
      add.call(id, sl, '`run` is not a string') if step.key?('run') && !step['run'].is_a?(String)
      add.call(id, sl, '`uses` is not a string') if step.key?('uses') && !step['uses'].is_a?(String)
      %w[with env].each do |k|
        add.call(id, sl, "`#{k}` is not a mapping of scalars") if step.key?(k) && !scalar_map?(step[k])
      end
      next unless checkout?(step) && step['with'].is_a?(Hash)

      (step['with'].keys - CHECKOUT_WITH).each { |k| add.call(id, sl, "unknown checkout input #{k}") }
    end
  end
  f
end

def scalar_map?(h)
  h.is_a?(Hash) && h.all? { |k, v| k.is_a?(String) && [String, Integer, Float, TrueClass, FalseClass, NilClass].include?(v.class) }
end

def w1_pinned_actions(wf)
  f = []
  lines = wf.text.lines
  jobs_node = ast_get(wf.ast, 'jobs')
  jobs(wf).each do |id, job|
    steps_node = ast_get(ast_get(jobs_node, id), 'steps')
    steps(job).each do |step, i|
      next unless step.key?('uses')

      node = steps_node.respond_to?(:children) ? ast_get(steps_node.children[i], 'uses') : nil
      raw = node ? lines[node.start_line].to_s : ''
      m = raw.match(/\A\s*(?:-\s+)?uses:\s+(\S+)\s+#\s+(\S+)\s*\z/)
      ok = m && node.plain && node.value == m[1] && PINNED.include?("#{m[1]} # #{m[2]}")
      next if ok

      f << Fail.new('W1', wf.file, id, step_label(step, i),
                    "uses #{step['uses'].inspect} is not one of the pinned lines (`owner/repo@sha # vX.Y.Z`)")
    end
  end
  f
end

def w2_no_expressions_in_scripts(wf)
  found = {}
  each_string(wf.data) do |s, path|
    next unless s.include?('${{')

    msg = if path.include?('run') then '`run` contains ${{' # a `run` at any depth
          elsif !expression_allowed?(path) then "expression in `#{path.grep(String).last}`"
          end
    job, step = where(path)
    found[[job, step, msg]] ||= Fail.new('W2', wf.file, job, step, msg) if msg
  end
  found.values
end

def expression_allowed?(path)
  return EXPR_TOP.include?(path[0]) unless path[0] == 'jobs'
  return EXPR_JOB.include?(path[2]) unless path[2] == 'steps'

  EXPR_STEP.include?(path[4])
end

def w3_top_level_permissions(wf)
  return [] if wf.data.key?('permissions')

  [Fail.new('W3', wf.file, nil, nil, 'no top-level `permissions`')]
end

def w4_runner(wf)
  jobs(wf).reject { |_, job| job['runs-on'] == 'ubuntu-24.04' }.map do |id, job|
    Fail.new('W4', wf.file, id, nil, "runs-on #{job['runs-on'].inspect}, expected ubuntu-24.04")
  end
end

def w5_checkout_credentials(wf)
  f = []
  jobs(wf).each do |id, job|
    steps(job).each do |step, i|
      next unless checkout?(step)

      with = step['with'].is_a?(Hash) ? step['with'] : {}
      if with.key?('ssh-key')
        next if PRIVILEGED.include?([wf.file, id])

        f << Fail.new('W5', wf.file, id, step_label(step, i), '`ssh-key` outside comment.yml/comment and accept.yml/record')
      elsif ![false, 'false'].include?(with['persist-credentials'])
        f << Fail.new('W5', wf.file, id, step_label(step, i), 'checkout without `persist-credentials: false`')
      end
    end
  end
  f
end

def w6_triggers(wf)
  t = triggers(wf)
  return [Fail.new('W6', wf.file, nil, nil, 'no triggers')] if t.empty?

  t.reject { |e| EVENTS.include?(e) }.map do |e|
    Fail.new('W6', wf.file, nil, nil, "trigger #{e.inspect} is not one of the policy events")
  end
end

def w7_environment_and_secrets(wf)
  f = []
  jobs(wf).each do |id, job|
    next unless job.key?('environment')

    env = job['environment']
    name = env.is_a?(Hash) ? env['name'] : env
    allowed = if !name.is_a?(String) || name.include?('${{') then false
              elsif name.casecmp('results').zero? then PRIVILEGED.include?([wf.file, id])
              elsif name.casecmp('github-pages').zero? then [wf.file, id] == %w[site.yml deploy]
              else false
              end
    f << Fail.new('W7', wf.file, id, nil, "environment #{name.inspect} not allowed in this job") unless allowed
  end
  each_string(wf.data) do |s, path|
    next unless s.scan(/\$\{\{(.*?)\}\}/m).flatten.any? { |e| e =~ /\bsecrets\b/i }

    job, n = where(path)
    all = jobs(wf).fetch(job, {})['steps']
    step = n && all.is_a?(Array) ? all[n.to_i - 1] : nil
    ok = PRIVILEGED.include?([wf.file, job]) && step.is_a?(Hash) && checkout?(step) &&
         path[4..-1] == %w[with ssh-key] && s == DEPLOY_KEY
    next if ok

    f << Fail.new('W7', wf.file, job, n, "`secrets` outside the deploy key's checkout: #{s.strip}")
  end
  f
end

def w8_untrusted_side(wf)
  return [] unless wf.file == 'submission.yml' || triggers(wf).include?('pull_request_target')

  f = []
  add = ->(job, msg) { f << Fail.new('W8', wf.file, job, nil, msg) }
  add.call(nil, 'contains `secrets`') if wf.text =~ /\bsecrets\s*[.\[]/i || wf.text =~ /\$\{\{[^}]*\bsecrets\b/i
  walk_keys(wf.data) { |k, path| add.call(where(path)[0], '`environment` on the untrusted side') if k == 'environment' }
  perm_ok = lambda do |perms, job|
    allowed = { 'contents' => 'read' }
    allowed['actions'] = 'read' if job == 'gate'
    perms.is_a?(Hash) && perms.all? { |k, v| allowed[k] == v }
  end
  add.call(nil, "top-level permissions #{wf.data['permissions'].inspect}: only contents: read") unless perm_ok.call(wf.data['permissions'], nil)
  jobs(wf).each do |id, job|
    next unless job.key?('permissions')
    next if perm_ok.call(job['permissions'], id)

    add.call(id, "permissions #{job['permissions'].inspect}: only contents: read (and actions: read in gate)")
  end
  f
end

def walk_keys(node, path = [], &blk)
  case node
  when Hash then node.each { |k, v| blk.call(k, path); walk_keys(v, path + [k], &blk) }
  when Array then node.each_with_index { |v, i| walk_keys(v, path + [i], &blk) }
  end
end

def w9_untrusted_text(wf)
  f = []
  wf.text.lines.each_with_index do |line, i|
    n = normal(line)
    UNTRUSTED_TEXT.each do |needle|
      f << Fail.new('W9', wf.file, nil, nil, "line #{i + 1} contains #{needle}") if n.include?(needle)
    end
  end
  f
end

def w10_checkout_ref(wf)
  f = []
  pr_side = (triggers(wf) & %w[pull_request_target workflow_run]).any?
  jobs(wf).each do |id, job|
    steps(job).each do |step, i|
      next unless checkout?(step) && step['with'].is_a?(Hash)

      with = step['with']
      if with.key?('repository')
        f << Fail.new('W10', wf.file, id, step_label(step, i), "checkout of repository #{with['repository'].inspect}")
      end
      next unless pr_side && with.key?('ref')

      ref = with['ref']
      next if ['main', 'refs/heads/main'].include?(ref)
      next if [wf.file, id] == %w[submission.yml score] && ref == '${{ needs.gate.outputs.base }}'

      f << Fail.new('W10', wf.file, id, step_label(step, i), "checkout of ref #{ref.inspect} in a #{(triggers(wf) & %w[pull_request_target workflow_run]).join('/')} workflow")
    end
  end
  f
end

def w11_permissions(wf)
  f = []
  check = lambda do |perms, job|
    unless perms.is_a?(Hash)
      f << Fail.new('W11', wf.file, job, nil, "permissions #{perms.inspect}: must be a mapping (never write-all)")
      return
    end
    perms.each do |scope, level|
      unless SCOPES.include?(scope) && %w[read write none].include?(level)
        f << Fail.new('W11', wf.file, job, nil, "unknown permission #{scope.inspect}: #{level.inspect}")
        next
      end
      next unless level == 'write'
      next if job && WRITES.fetch([wf.file, job], []).include?(scope)

      f << Fail.new('W11', wf.file, job, nil, "#{scope}: write not allowed #{job ? 'in this job' : 'at the top level'}")
    end
  end
  check.call(wf.data['permissions'], nil) if wf.data.key?('permissions')
  jobs(wf).each { |id, job| check.call(job['permissions'], id) if job.key?('permissions') }
  f
end

def w12_continue_on_error(wf)
  f = []
  jobs(wf).each do |id, job|
    if job.key?('continue-on-error') && job['continue-on-error'] != false
      f << Fail.new('W12', wf.file, id, nil, '`continue-on-error` on a job')
    end
    steps(job).each do |step, i|
      next unless step.key?('continue-on-error') && step['continue-on-error'] != false

      download = step['uses'].is_a?(String) && step['uses'].start_with?('actions/download-artifact@')
      next if download && step['continue-on-error'] == true

      f << Fail.new('W12', wf.file, id, step_label(step, i), "`continue-on-error: #{step['continue-on-error']}` on a step that is not a download")
    end
  end
  f
end

def w13_head_values_in_env(wf)
  f = []
  each_string(wf.data) do |s, path|
    next unless normal(s) =~ HEAD_VALUE
    next if in_env?(path)

    job, step = where(path)
    f << Fail.new('W13', wf.file, job, step, "PR head value outside `env:` (in #{path.last(2).join('.')})")
  end
  f
end

RULES = %i[w0_structure w1_pinned_actions w2_no_expressions_in_scripts w3_top_level_permissions
           w4_runner w5_checkout_credentials w6_triggers w7_environment_and_secrets
           w8_untrusted_side w9_untrusted_text w10_checkout_ref w11_permissions
           w12_continue_on_error w13_head_values_in_env].freeze

def check_file(path)
  wf, fails = load(path)
  return fails unless wf

  RULES.flat_map do |rule|
    send(rule, wf)
  rescue StandardError => e # a rule that cannot read the file fails it
    [Fail.new('W0', wf.file, nil, nil, "#{rule} could not run: #{e.class}: #{e.message}")]
  end
end

dir = ARGV.fetch(0)
files = Dir.exist?(dir) ? Dir.children(dir).select { |n| n =~ /\.ya?ml\z/i }.sort.map { |n| File.join(dir, n) } : []
if files.empty?
  puts 'no workflows'
  exit 1
end
fails = files.flat_map { |p| check_file(p) }
fails.each { |x| puts x }
puts "#{files.size} workflow file(s), #{fails.size} failure(s)"
exit(fails.empty? ? 0 : 1)
RUBY
)

check() { ruby -ryaml -e "$CHECKER" "$1"; }

FAILS=0
fail() {
  printf 'FAIL %s\n' "$1"
  FAILS=$((FAILS + 1))
}

# Every fixture case must make exactly its expected rules fire (none, and exit 0, for the good one),
# and every rule must be shown to fire on its own in at least one case.
self_test() {
  local case_dir name want got out rc covered=' ' rule empty
  for case_dir in "$FIXTURES"/*/; do
    if [ ! -d "$case_dir" ]; then
      fail "no fixture cases in $FIXTURES"
      break
    fi
    name=$(basename "$case_dir")
    if [ ! -f "$case_dir/expect" ]; then
      fail "fixture $name: no expect file"
      continue
    fi
    want=$(tr ' ' '\n' <"$case_dir/expect" | sed '/^$/d' | sort -u | tr '\n' ' ')
    set +e
    out=$(check "$case_dir")
    rc=$?
    set -e
    got=$(printf '%s\n' "$out" | sed -n 's/^\(W[0-9][0-9]*\) .*/\1/p' | sort -u | tr '\n' ' ')
    if [ "$got" != "$want" ] || { [ -z "$want" ] && [ "$rc" != 0 ]; } || { [ -n "$want" ] && [ "$rc" != 1 ]; }; then
      fail "fixture $name: want [${want}] exit $([ -z "$want" ] && echo 0 || echo 1), got [${got}] exit $rc"
      printf '%s\n' "$out" | sed 's/^/    /'
    else
      printf 'ok fixture %s [%s]\n' "$name" "${want% }"
    fi
    case "$want" in *' '?*' ') ;; ?*) covered="$covered${want}" ;; esac
  done
  for rule in W0 W1 W2 W3 W4 W5 W6 W7 W8 W9 W10 W11 W12 W13; do
    case "$covered" in *" $rule "*) ;; *) fail "no fixture fires $rule alone" ;; esac
  done
  empty=$(mktemp -d "${TMPDIR:-/tmp}/workflows-test.XXXXXX")
  set +e
  out=$(check "$empty")
  rc=$?
  set -e
  rmdir "$empty"
  if [ "$rc" = 1 ] && [ "$out" = 'no workflows' ]; then
    echo 'ok empty directory: no workflows'
  else fail "empty directory: exit $rc, $out"; fi
}

case "${1:-}" in
--dir)
  check "${2:?--dir needs a directory}"
  exit
  ;;
--self-test)
  self_test
  ;;
'')
  if check "$REPO/.github/workflows"; then
    echo 'ok .github/workflows'
  else fail '.github/workflows'; fi
  self_test
  ;;
*)
  echo 'usage: workflows.test.sh [--dir DIR | --self-test]' >&2
  exit 2
  ;;
esac

if [ "$FAILS" != 0 ]; then
  printf '%s failed\n' "$FAILS"
  exit 1
fi
echo 'all passed'
