const release = '2.x';
// Explicit ASCII word boundaries match Prow. The u flag consumes whole code points.
const wip = /^[^A-Za-z0-9_]?[Ww][Ii][Pp][^A-Za-z0-9_]/u;
const intro = /^(?:\[[Ww][Ii][Pp]\]|\([Ww][Ii][Pp]\)|[Ww][Ii][Pp](?::|(?=[ \t])))[ \t]*/u;
const marker = /^\[[ \t]*[Rr][Ee][Ll][Ee][Aa][Ss][Ee](?:[ \t]+|-)2\.[Xx][ \t]*\][ \t]*/u;
const whitespace = /^[\p{White_Space}\x1c-\x1f]/u;

function normalize(title, base) {
  const isWip = wip.test(title);
  const wipPrefix = isWip ? title.match(intro)?.[0] : '';
  if (wipPrefix === undefined) return [title, 'unusual WIP introducer'];

  let subject = title.slice(wipPrefix.length);
  let match = subject.match(marker);
  while (match) {
    subject = subject.slice(match[0].length);
    match = subject.match(marker);
  }
  if (!subject || whitespace.test(subject)) return [title, 'empty subject or leading whitespace'];

  const candidate = wipPrefix + (base === release ? '[release 2.x] ' : '') + subject;
  if (wip.test(candidate) !== isWip) return [title, 'Prow WIP state would change'];
  return [candidate, candidate === title ? 'unchanged' : 'candidate'];
}

class RequestTimeout extends Error {}

function status(error) {
  const value = error?.status;
  return Number.isInteger(value) && value >= 100 && value <= 599 ? value : null;
}

function isTimeout(error) {
  return error?.name === 'TimeoutError'
    || ['ETIMEDOUT', 'UND_ERR_CONNECT_TIMEOUT'].includes(error?.code);
}

async function request(pulls, method, params) {
  const signal = AbortSignal.timeout(10_000);
  try {
    return await pulls[method]({...params, request: {signal}});
  } catch (error) {
    // Octokit can wrap a deadline abort as a request error.
    if (signal.aborted || isTimeout(error) || isTimeout(error?.cause)) {
      throw new RequestTimeout();
    }
    throw error;
  }
}

async function read(pulls, params) {
  let response;
  try {
    response = await request(pulls, 'get', params);
  } catch (error) {
    const code = status(error);
    if (!(error instanceof RequestTimeout) && (code === null || code < 500)) throw error;
    response = await request(pulls, 'get', params);
  }
  const pull = response.data;
  if (pull.number !== params.pull_number || !['open', 'closed'].includes(pull.state)
      || typeof pull.title !== 'string' || typeof pull.base?.ref !== 'string' || !pull.base.ref) {
    throw new Error();
  }
  return pull;
}

module.exports = async function handle({github, context, core}) {
  const report = (result, detail) => {
    const method = {deferred: 'notice', raced: 'notice', 'bot-denied': 'warning', failed: 'setFailed'}[result] || 'info';
    core[method](detail ? result + ': ' + detail : result);
    return result;
  };

  try {
    const event = context.payload;
    if (context.eventName !== 'pull_request_target' || context.ref !== 'refs/heads/master'
        || event.repository?.default_branch !== 'master') return report('unchanged');
    const {action, number} = event;
    const eventBase = event.pull_request?.base?.ref;
    const oldBase = event.changes?.base?.ref?.from;
    if (!Number.isSafeInteger(number) || number <= 0 || typeof eventBase !== 'string' || !eventBase) {
      throw new Error();
    }
    if (!['opened', 'reopened', 'edited'].includes(action)) return report('unchanged');
    const retargeted = action === 'edited' && typeof oldBase === 'string' && oldBase && oldBase !== eventBase;
    const leavingRelease = retargeted && oldBase === release;
    if (eventBase !== release && !leavingRelease) return report('unchanged');
    if (action === 'edited' && !retargeted && typeof event.changes?.title?.from !== 'string') {
      return report('unchanged');
    }

    const {owner, repo} = context.repo;
    if (typeof owner !== 'string' || !/^[A-Za-z0-9_-]+$/.test(owner)
        || typeof repo !== 'string' || !/^[A-Za-z0-9_.-]+$/.test(repo)) {
      throw new Error();
    }
    const params = {owner, repo, pull_number: number};
    const pulls = github.rest.pulls;
    const first = await read(pulls, params);
    const liveBase = first.base.ref;
    if (first.state !== 'open' || (liveBase !== release && !(leavingRelease && liveBase === eventBase))) {
      return report('unchanged');
    }
    const [title, reason] = normalize(first.title, liveBase);
    if (title === first.title) return reason === 'unchanged' ? report('unchanged') : report('deferred', reason);

    for (let attempt = 0; attempt < 2; attempt++) {
      const current = await read(pulls, params);
      if (current.state !== 'open' || current.base.ref !== liveBase) return report('raced');
      if (attempt && current.title === title) return report('written', 'confirmed after timeout');
      if (current.title !== first.title) return report('raced');
      if (wip.test(current.title) !== wip.test(title)) return report('deferred', 'Prow WIP state would change');
      try {
        await request(pulls, 'update', {...params, title});
        return report('written');
      } catch (error) {
        if (status(error) === 403 && context.actor === 'dependabot[bot]') {
          return report('bot-denied', 'PATCH HTTP 403. Bot acceptance failed. Repair the title manually.');
        }
        if (!(error instanceof RequestTimeout)) throw error;
        if (attempt) return report('failed', 'PATCH timed out twice');
      }
    }
  } catch (error) {
    if (error instanceof RequestTimeout) return report('failed', 'GET timed out twice');
    const code = status(error);
    return report('failed', code ? 'API HTTP ' + code : 'invalid input, response, or transport failure');
  }
};
module.exports.normalize = normalize;
module.exports.isWip = title => wip.test(title);
