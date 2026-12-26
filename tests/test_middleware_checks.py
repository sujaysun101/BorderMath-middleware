
import unittest,sys; sys.path.insert(0,"tools")
from middleware_checks import guard, tag_lines, next_request_id
class T(unittest.TestCase):
 def test_guard(self):
  self.assertEqual(guard({}),401); self.assertEqual(guard({"authorization":"Bearer x"}),200)
 def test_ids_and_tags(self):
  a,b=next_request_id(),next_request_id(); self.assertNotEqual(a,b)
  self.assertEqual(tag_lines(["start"],a),[f"[{a}] start"])
if __name__=="__main__": unittest.main()
