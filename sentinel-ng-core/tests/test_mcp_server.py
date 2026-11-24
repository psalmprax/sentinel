import pytest
from app.mcp_server import mcp

@pytest.mark.asyncio
async def test_mcp_tool_registration():
    # FastMCP list_tools is typically async in newer versions
    tools = await mcp.list_tools()
    tool_names = [t.name for t in tools]
    
    expected_tools = [
        "get_account_history",
        "analyze_network_graph",
        "evaluate_compliance",
        "query_mpc_federation"
    ]
    
    for tool in expected_tools:
        assert tool in tool_names
        print(f"Verified tool: {tool}")

@pytest.mark.asyncio
async def test_mcp_tool_execution_mock():
    # Test a simple tool call signature
    tools = await mcp.list_tools()
    tool = next(t for t in tools if t.name == "get_account_history")
    assert tool.description is not None
    schema = getattr(tool, "input_schema", None) or tool.inputSchema   # 2.x snake_case, 1.x camelCase
    assert set(schema["properties"]) == {"account_id", "limit"} and schema["required"] == ["account_id"]


@pytest.mark.asyncio
async def test_mcp_tool_runs_against_the_database():
    # A real call through the MCP layer, not just the listing: catches SDK changes in call_tool and results
    result = await mcp.call_tool("get_account_history", {"account_id": "NO_SUCH_ACCOUNT_MCP", "limit": 3})
    if isinstance(result, tuple):                   # mcp 1.x: (content blocks, structured result)
        content = result[0]
    else:                                           # mcp 2.x: CallToolResult
        assert not result.is_error
        content = result.content
    text = " ".join(getattr(c, "text", "") for c in content)
    assert text                                     # the tool answered with text
