pub mod bridge;
pub mod discovery;
pub mod jsonpath;
pub mod tools;
pub mod transport;

pub use bridge::{
    ManageBreakpointsBridgeParams, McpHostBridge, NullMcpHostBridge, ReplayFlowParams,
    ReplayHeaderOverride,
};
pub use discovery::{
    McpDiscoveryInfo, default_user_discovery_path, remove_discovery_file, write_discovery_file,
};
pub use jsonpath::extract_json_path;
pub use tools::{OpenCharlesMcpServer, ssl_include_entry};
pub use transport::{McpHttpHandle, serve_stdio, start_streamable_http};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jsonpath_extracts_nested_fields_indices_wildcards_and_recursive() {
        let doc = json!({
            "order_id": "ord-42",
            "items": [
                {"sku": "A", "price": 10},
                {"sku": "B", "price": 20}
            ],
            "nested": {
                "error": {"code": "E_TIMEOUT"}
            }
        });

        let id = extract_json_path(&doc, "$.order_id").unwrap();
        assert_eq!(id, vec![&json!("ord-42")]);

        let skus = extract_json_path(&doc, "$.items[*].sku").unwrap();
        assert_eq!(skus, vec![&json!("A"), &json!("B")]);

        let second = extract_json_path(&doc, "$.items[1].price").unwrap();
        assert_eq!(second, vec![&json!(20)]);

        let code = extract_json_path(&doc, "$..code").unwrap();
        assert_eq!(code, vec![&json!("E_TIMEOUT")]);
    }

    #[tokio::test]
    async fn stdio_async_rw_transport_initialize_and_list_12_tools() {
        use std::sync::Arc;

        use och_ai::AiTraceStore;
        use och_rules::RuleEngine;
        use och_storage::{StorageConfig, StorageEngine};
        use rmcp::ServiceExt;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(StorageEngine::open(dir.path(), StorageConfig::default()).unwrap());
        let rules = Arc::new(RuleEngine::default());
        let ai_traces = Arc::new(AiTraceStore::default());
        let server = OpenCharlesMcpServer::new(
            Arc::clone(&storage),
            rules,
            ai_traces,
            Arc::new(NullMcpHostBridge),
        );

        let (server_io, client_io) = tokio::io::duplex(65_536);
        let serve_task = tokio::spawn(async move {
            let running = server.serve(server_io).await.expect("serve async_rw");
            let _ = running.waiting().await;
        });

        let (reader, mut writer) = tokio::io::split(client_io);
        let mut lines = BufReader::new(reader).lines();

        let init_msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "stdio-unit-test", "version": "0.1.0"}
            }
        });
        writer
            .write_all(format!("{init_msg}\n").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        let init_resp_line = lines.next_line().await.unwrap().expect("initialize response");
        let init_resp: serde_json::Value = serde_json::from_str(&init_resp_line).unwrap();
        assert_eq!(init_resp["id"], 1);
        assert!(init_resp.get("result").is_some(), "unexpected init: {init_resp}");

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        writer
            .write_all(format!("{notif}\n").as_bytes())
            .await
            .unwrap();

        let list_msg = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        writer
            .write_all(format!("{list_msg}\n").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();

        let list_resp_line = lines.next_line().await.unwrap().expect("tools/list response");
        let list_resp: serde_json::Value = serde_json::from_str(&list_resp_line).unwrap();
        let tools = list_resp["result"]["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 14, "expected 14 MCP tools over stdio transport");

        drop(lines);
        drop(writer);
        tokio::time::timeout(std::time::Duration::from_secs(5), serve_task)
            .await
            .expect("stdio serve_task should terminate on EOF")
            .unwrap();
        storage.shutdown().await.unwrap();
    }
}
