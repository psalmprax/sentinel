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
    # Parameters in different MCP versions can be in inputSchema or similar
    assert hasattr(tool, "inputSchema") or hasattr(tool, "parameters")
