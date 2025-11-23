# Development Guidelines

## Filesystem Access

**CRITICAL:** This project requires direct filesystem access to the user's macOS system. Always use the **filesystem MCP tools** for file operations, not container tools.

### Correct Tools for File Operations

**✅ USE THESE (Filesystem MCP):**
- `filesystem:write_file` - Create or overwrite files
- `filesystem:read_text_file` - Read file contents
- `filesystem:edit_file` - Make line-based edits
- `filesystem:list_directory` - List directory contents
- `filesystem:create_directory` - Create directories
- `filesystem:directory_tree` - Get recursive directory structure
- `filesystem:search_files` - Search for files by pattern
- `filesystem:get_file_info` - Get file metadata

**❌ DO NOT USE (Container tools):**
- `create_file` - Writes to container, not user's filesystem
- `view` - Reads from container filesystem
- `str_replace` - Edits container files
- `bash_tool` for file operations - Works in container only

### When Container Tools ARE Appropriate

**✅ bash_tool is fine for:**
- Running git commands (`git status`, `git add`, etc.)
- Testing Python scripts (`python server.py`)
- Installing dependencies (`pip install`, `npm install`)
- Running Docker commands (`docker build`, `docker-compose up`)
- System operations that don't create persistent files

### Why This Matters

The container tools write to an ephemeral filesystem that exists only in Claude's container. Files created there:
- Are invisible to the user
- Don't persist across sessions
- Can't be committed to git
- Can't be used by the user's development tools

The filesystem MCP tools write directly to `/Users/sa/` and are immediately visible to the user.

## Development Workflow

### Creating New Files
```
# Correct
filesystem:write_file → /Users/sa/repos/...

# Wrong
create_file → Container only
```

### Reading Files
```
# Correct
filesystem:read_text_file → User's actual files

# Wrong
view → Container copy (may be out of sync)
```

### Editing Files
```
# Correct
filesystem:edit_file → Direct edits to user's files

# Wrong  
str_replace → Edits container copy
```

### Checking Directory Contents
```
# Correct
filesystem:list_directory → User's actual directories

# Wrong
bash_tool ls → Container directories
```

## Project Structure Access

All development work happens in:
```
/Users/sa/repos/claude-threat-intel-project-instructions/
```

This directory is accessible via filesystem MCP tools. Always verify file operations by listing the directory after writes to confirm files were created successfully on the user's filesystem.

## Verification Pattern

After creating or modifying files, always verify:

```
1. filesystem:write_file → Create file
2. filesystem:list_directory → Verify it appears
3. filesystem:read_text_file → Verify contents (if needed)
```

This ensures we're writing to the user's actual filesystem, not the container.
