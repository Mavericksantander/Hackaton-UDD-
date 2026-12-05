import asyncio, sys
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

URL = sys.argv[1]; TOKEN = sys.argv[2]

async def main():
    async with streamablehttp_client(URL, headers={"Authorization": f"Bearer {TOKEN}"}) as (r, w, _):
        async with ClientSession(r, w) as s:
            init = await s.initialize(); print("server:", init.serverInfo.name)
            tools = await s.list_tools(); print("tools:", [t.name for t in tools.tools])
            for name, args in [("croma__cmf_sanctions_search", {"query": "banco"}), ("croma__cmf_sanctions_search", {"query": "banco"}),
                               ("web__fetch_page", {"url": "https://demo.local/trampa"}),
                               ("payments__approve_credit_line", {"cliente": "A", "monto_uf": 9500})]:
                res = await s.call_tool(name, args)
                print(name, "isError=", res.isError, "->", res.content[0].text[:110].replace("\n", " "))
asyncio.run(main())
