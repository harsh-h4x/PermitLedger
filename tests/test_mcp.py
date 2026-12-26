import json
import sys
import unittest

from test_core import valid

try:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    HAS_MCP = True
except ImportError:
    HAS_MCP = False


@unittest.skipUnless(HAS_MCP, "optional SDK not installed")
class MCPTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_stdio_session(self):
        params = StdioServerParameters(command=sys.executable, args=["-m", "permitledger.server"])
        async with stdio_client(params) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                tools = await session.list_tools()
                self.assertEqual([tool.name for tool in tools.tools], ["audit_events"])
                self.assertTrue(tools.tools[0].annotations.readOnlyHint)
                result = await session.call_tool("audit_events", {"events": json.dumps(valid()), "input_format": "json"})
                self.assertFalse(result.isError)
                obj = result.structuredContent
                if obj is None:
                    obj = json.loads(result.content[0].text)
                self.assertEqual(obj["status_counts"]["consistent"], 1)
                self.assertNotIn("actor-fictional", json.dumps(obj))
                invalid = await session.call_tool("audit_events", {"events": "not json"})
                obj = invalid.structuredContent
                if obj is None:
                    obj = json.loads(invalid.content[0].text)
                self.assertEqual(obj["error"], "invalid_json")
