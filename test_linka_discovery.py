import unittest
from linka_discovery import category, normalize_url, safe_url, same_host

class DiscoveryHelpersTest(unittest.TestCase):
    def test_secret_query_values_are_redacted(self):
        value = safe_url("https://example.com/data?api_key=abc123&zoom=12#map")
        self.assertIn("api_key=REDACTED", value)
        self.assertIn("zoom=12", value)
        self.assertNotIn("abc123", value)
        self.assertNotIn("#map", value)

    def test_map_tile_categories(self):
        self.assertEqual(category("https://tiles.example.com/12/123/456.png"), "کاشی نقشه")

    def test_geo_data_categories(self):
        self.assertEqual(category("https://example.com/data.geojson"), "داده/سرویس جغرافیایی")

    def test_fetch_xhr_category(self):
        self.assertEqual(category("https://example.com/custom-resource", "xhr"), "درخواست Fetch/XHR")

    def test_same_host_allows_subdomains(self):
        self.assertTrue(same_host("https://cdn.example.com/a.js", "example.com"))
        self.assertFalse(same_host("https://notexample.com/a.js", "example.com"))

    def test_url_without_scheme_gets_https(self):
        self.assertEqual(normalize_url("example.com/map"), "https://example.com/map")

    def test_empty_url_uses_default(self):
        self.assertEqual(normalize_url(""), "https://linka.ir/map?coordinates")

    def test_invalid_url_is_rejected(self):
        with self.assertRaises(ValueError):
            normalize_url("not a url")

if __name__ == "__main__":
    unittest.main()
