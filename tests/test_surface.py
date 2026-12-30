import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from surface import parse_nmap,diff_assets
ROOT=Path(__file__).resolve().parents[1]
class SurfaceTests(unittest.TestCase):
 def test_parse_fixture(self):
  data=parse_nmap(ROOT/"samples/nmap-lab.xml")
  self.assertEqual(data["assets"][0]["ip"],"192.0.2.10")
  self.assertEqual(len(data["assets"][0]["services"]),3)
 def test_detect_new_service(self):
  old={"assets":[{"ip":"192.0.2.1","services":[]}]}
  new={"assets":[{"ip":"192.0.2.1","services":[{"protocol":"tcp","port":8080,"state":"open","service":"http-alt"}]}]}
  self.assertEqual(diff_assets(old,new)[0]["change"],"newly-exposed-service")
if __name__=="__main__":unittest.main()
