"""Starts the MCP server as an agent does. Integration/linux/commands.py gives it the name of one."""
import subprocess

raise SystemExit(subprocess.run(["/usr/local/bin/secret", "mcp"]).returncode)
