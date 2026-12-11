import readline from 'node:readline';
import {
  TOOL_DEFINITIONS,
  scanAndRedactPrompt,
  buildGatewayRequest,
  checkGatewayHealth,
  listTeamKeysAndQuotas,
  listSecurityEvents,
} from './tools.mjs';

export const SERVER_INFO = {
  name: 'bosapi-mcp-server',
  version: '0.1.1',
};

const SUPPORTED_PROTOCOLS = ['2025-03-26', '2024-11-05'];

export async function handleRpcMessage(message) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: message?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request' },
    };
  }

  const { id, method, params = {} } = message;
  const isNotification = id === undefined;

  if (isNotification) {
    return null;
  }

  if (method === 'initialize') {
    const requested = params?.protocolVersion;
    const negotiated = SUPPORTED_PROTOCOLS.includes(requested)
      ? requested
      : '2024-11-05';
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: negotiated,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions:
          'BOS API MCP Server provides offline prompt-injection & secret-redaction checks plus health, quota, and security-event inspection for self-hosted BOS API gateways (https://github.com/varium-ai/bosapi).',
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: TOOL_DEFINITIONS },
    };
  }

  if (method === 'resources/list') {
    return { jsonrpc: '2.0', id, result: { resources: [] } };
  }

  if (method === 'prompts/list') {
    return { jsonrpc: '2.0', id, result: { prompts: [] } };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments || {};

    try {
      let payload;
      switch (toolName) {
        case 'scan_prompt_security':
          if (typeof args.text !== 'string') {
            return {
              jsonrpc: '2.0',
              id,
              error: { code: -32602, message: 'Missing required string parameter: text' },
            };
          }
          payload = scanAndRedactPrompt(args);
          break;
        case 'build_gateway_request':
          payload = buildGatewayRequest(args);
          break;
        case 'check_gateway_health':
          payload = await checkGatewayHealth(args);
          break;
        case 'list_team_keys_and_quotas':
          payload = await listTeamKeysAndQuotas(args);
          break;
        case 'list_security_events':
          payload = await listSecurityEvents(args);
          break;
        default:
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
          };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ error: err?.message || String(err) }, null, 2),
            },
          ],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${String(method)}` },
  };
}

export function startStdioServer(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let queue = Promise.resolve();

  rl.on('line', line => {
    const trimmed = line.trim();
    if (!trimmed) return;

    queue = queue.then(async () => {
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        output.write(
          `${JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Parse error' },
          })}\n`,
        );
        return;
      }

      const response = await handleRpcMessage(parsed);
      if (response) {
        output.write(`${JSON.stringify(response)}\n`);
      }
    });
  });

  return rl;
}
