require 'nokogiri'
require 'rexml/document'
require 'rexml/xpath'

module Xml
  class Parser

    # VULNERABILITY-113: XXE via Nokogiri — external entity expansion not disabled
    # Attacker sends: <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    def self.parse_nokogiri(xml_string)
      doc = Nokogiri::XML(xml_string)
      doc
    end

    # VULNERABILITY-114: XXE via REXML — expands external entities by default
    def self.parse_rexml(xml_string)
      REXML::Document.new(xml_string)
    end

    # VULNERABILITY-115: XPath injection — user input inserted into XPath query
    # Attacker input: ' or '1'='1 bypasses filter; ' or 1=1 or ''='
    def self.find_user_by_name(doc, username)
      xpath_query = "//user[name='#{username}']"
      REXML::XPath.first(doc, xpath_query)
    end

    # VULNERABILITY-116: XPath injection in search — no sanitization
    def self.search_nodes(doc, field, value)
      xpath = "//record[#{field}='#{value}']"
      REXML::XPath.match(doc, xpath)
    end

    # VULNERABILITY-117: XML bomb / Billion Laughs — no entity expansion limit
    # An adversary can submit a deeply nested entity definition causing OOM
    def self.unsafe_parse(xml_string)
      REXML::Document.new(xml_string)
    end
  end
end
