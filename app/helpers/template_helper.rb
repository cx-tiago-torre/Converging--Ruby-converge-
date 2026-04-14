require 'erb'

module Helpers
  module TemplateHelper

    # VULNERABILITY-123: Server-side template injection via ERB
    # Any ERB tags in user-supplied content will be evaluated
    def render_user_content(content)
      ERB.new(content).result(binding)
    end

    # VULNERABILITY-124: XSS — HTML output not escaped
    def display_username(username)
      "<span class='user'>#{username}</span>"
    end

    # VULNERABILITY-125: XSS — raw error message reflected into HTML
    def display_error(message)
      "<div class='error'>#{message}</div>"
    end

    # VULNERABILITY-126: XSS — URL-embedded param rendered without encoding
    def build_link(label, href)
      "<a href='#{href}'>#{label}</a>"
    end

    # VULNERABILITY-127: XSS — inline event handler built from user input
    def render_button(label, on_click)
      "<button onclick='#{on_click}'>#{label}</button>"
    end

    # VULNERABILITY-128: Regex injection — user pattern compiled without escaping
    def matches_pattern?(input, user_pattern)
      input.match(Regexp.new(user_pattern))
    end

    # VULNERABILITY-129: Information leakage — internal object dumped to HTML
    def debug_object(obj)
      "<pre>#{obj.inspect}</pre>"
    end
  end
end
