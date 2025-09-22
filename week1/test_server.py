#!/usr/bin/python3
"""
Simple XSS test server for testing DSXS
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
import html

class XSSTestHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Parse URL and parameters
        parsed_url = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed_url.query)
        
        # Get the 'id' parameter (vulnerable to XSS)
        id_param = params.get('id', [''])[0]
        
        # Create HTML response with reflected XSS
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>XSS Test Server</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .container {{ max-width: 800px; margin: 0 auto; }}
        .vulnerable {{ background: #ffe6e6; padding: 20px; border: 1px solid #ff9999; margin: 20px 0; }}
        .safe {{ background: #e6ffe6; padding: 20px; border: 1px solid #99ff99; margin: 20px 0; }}
        .info {{ background: #e6f3ff; padding: 20px; border: 1px solid #99ccff; margin: 20px 0; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>XSS Test Server</h1>
        
        <div class="info">
            <h2>Test Parameters</h2>
            <p><strong>ID Parameter:</strong> {id_param}</p>
            <p><strong>Raw ID:</strong> {repr(id_param)}</p>
        </div>
        
        <div class="vulnerable">
            <h2>Vulnerable Output (No Filtering)</h2>
            <p>ID: {id_param}</p>
        </div>
        
        <div class="vulnerable">
            <h2>Vulnerable Output (HTML Context)</h2>
            <p>ID: <span>{id_param}</span></p>
        </div>
        
        <div class="vulnerable">
            <h2>Vulnerable Output (Attribute Context)</h2>
            <input type="text" value="{id_param}" placeholder="Enter text">
        </div>
        
        <div class="vulnerable">
            <h2>Vulnerable Output (JavaScript Context)</h2>
            <script>
                var userInput = "{id_param}";
                document.write("User input: " + userInput);
            </script>
        </div>
        
        <div class="safe">
            <h2>Safe Output (HTML Escaped)</h2>
            <p>ID: {html.escape(id_param)}</p>
        </div>
        
        <div class="info">
            <h2>Test Forms</h2>
            <form method="POST" action="/">
                <label>POST Parameter Test:</label><br>
                <input type="text" name="post_param" placeholder="Enter POST parameter"><br><br>
                <input type="submit" value="Submit POST">
            </form>
        </div>
    </div>
</body>
</html>
        """
        
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(html_content.encode())
    
    def do_POST(self):
        # Parse POST data
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length).decode('utf-8')
        params = urllib.parse.parse_qs(post_data)
        
        # Get the 'post_param' parameter
        post_param = params.get('post_param', [''])[0]
        
        # Create HTML response with reflected XSS
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>XSS Test Server - POST Result</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .container {{ max-width: 800px; margin: 0 auto; }}
        .vulnerable {{ background: #ffe6e6; padding: 20px; border: 1px solid #ff9999; margin: 20px 0; }}
        .info {{ background: #e6f3ff; padding: 20px; border: 1px solid #99ccff; margin: 20px 0; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>POST XSS Test Result</h1>
        
        <div class="info">
            <h2>POST Parameters</h2>
            <p><strong>POST Parameter:</strong> {post_param}</p>
            <p><strong>Raw POST:</strong> {repr(post_param)}</p>
        </div>
        
        <div class="vulnerable">
            <h2>Vulnerable POST Output</h2>
            <p>POST Param: {post_param}</p>
        </div>
        
        <div class="vulnerable">
            <h2>Vulnerable POST Output (JavaScript Context)</h2>
            <script>
                var postInput = "{post_param}";
                document.write("POST input: " + postInput);
            </script>
        </div>
        
        <p><a href="/">Back to GET form</a></p>
    </div>
</body>
</html>
        """
        
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(html_content.encode())

def run_server(port=8080):
    server_address = ('', port)
    httpd = HTTPServer(server_address, XSSTestHandler)
    print(f"XSS Test Server running on http://localhost:{port}")
    print("Test URLs:")
    print(f"  GET:  http://localhost:{port}/?id=test")
    print(f"  POST: http://localhost:{port}/ (use the form)")
    print("\nPress Ctrl+C to stop the server")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
        httpd.server_close()

if __name__ == "__main__":
    run_server()
