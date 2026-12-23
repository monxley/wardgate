while IFS= read -r request; do
    case "$request" in
        *initialize*2025-03-26*) echo '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26"}}' ;;
        *tools/list*) echo '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"echo"}]}}' ;;
        *tools/call*hello*echo*) echo '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"hello AKIAABCDEFGHIJKLMNOP"}]}}' ;;
        *) exit 1 ;;
    esac
done
