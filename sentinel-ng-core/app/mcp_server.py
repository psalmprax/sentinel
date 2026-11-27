import asyncio
import json
from typing import List, Dict, Any, Optional
try:                                    # mcp 2.x
    from mcp.server.mcpserver import MCPServer
except ImportError:                     # mcp 1.x, where the same class was called FastMCP
    from mcp.server.fastmcp import FastMCP as MCPServer
from .graph_store import current_graph
from .regulatory_reporter import regulatory_reporter
from .mpc_federation import mpc_agent_tool
from .database import engine
from .models import Transaction
from sqlmodel import Session, select

# The MCP server. Works on mcp 1.x and 2.x; requirements.txt holds 1.x until CrewAI allows 2.x.
mcp = MCPServer("SentinelNG")

@mcp.tool()
async def get_account_history(account_id: str, limit: int = 10) -> str:
    """
    Retrieve transaction history for a specific account.
    
    Args:
        account_id: The unique identifier for the bank account.
        limit: Number of recent transactions to return (default 10).
    """
    with Session(engine) as session:
        statement = select(Transaction).where(
            (Transaction.sender_id == account_id) | (Transaction.receiver_id == account_id)
        ).order_by(Transaction.timestamp.desc()).limit(limit)
        results = session.exec(statement).all()
        return json.dumps([t.model_dump() for t in results], indent=2)

@mcp.tool()
async def analyze_network_graph(account_id: str) -> str:
    """
    Analyze the transaction graph for suspicious network patterns and risk metrics.
    
    Args:
        account_id: The account ID to center the analysis around.
    """
    result = current_graph().get_account_risk_from_graph(account_id)
    return json.dumps(result, indent=2)

@mcp.tool()
async def evaluate_compliance(transaction_data: str) -> str:
    """
    Evaluate if a transaction violates regulatory thresholds (CBN/NFIU).
    
    Args:
        transaction_data: JSON string of the transaction details.
    """
    try:
        data = json.loads(transaction_data)
        result = regulatory_reporter.validate_compliance([data])
        return json.dumps(result, indent=2)
    except Exception as e:
        return f"Error: {str(e)}"

@mcp.tool()
async def query_mpc_federation(account_id: str) -> str:
    """
    Securely query other banks in the federation about an account using MPC.
    
    Args:
        account_id: The account ID to check across the banking network.
    """
    try:
        # Use the underlying agent tool logic
        result = await mpc_agent_tool._arun(
            query_type="fraudster_check",
            account_id=account_id
        )
        return result
    except Exception as e:
        return f"Federation Query Failed: {str(e)}"

if __name__ == "__main__":
    # When run directly, start the MCP server
    mcp.run()
