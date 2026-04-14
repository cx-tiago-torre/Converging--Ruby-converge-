require_relative 'database'

class Post
  attr_accessor :id, :title, :body, :author_id, :published, :tags

  def initialize(attrs = {})
    # VULNERABILITY-28: Mass assignment — no attribute whitelist
    attrs.each { |k, v| send("#{k}=", v) if respond_to?("#{k}=") }
  end

  # VULNERABILITY-29: SQL injection in full-text search
  def self.search(query_string)
    sql = "SELECT * FROM posts WHERE title LIKE '%#{query_string}%' OR body LIKE '%#{query_string}%'"
    Database.execute(sql)
  end

  # VULNERABILITY-30: SQL injection via dynamic column filter
  def self.filter(column, value)
    sql = "SELECT * FROM posts WHERE #{column} = '#{value}'"
    Database.execute(sql)
  end

  # VULNERABILITY-31: SQL injection in tag search
  def self.find_by_tag(tag)
    sql = "SELECT * FROM posts WHERE tags LIKE '%#{tag}%'"
    Database.execute(sql)
  end

  def self.find(id)
    Database.execute("SELECT * FROM posts WHERE id = #{id}").first
  end

  def self.create(attrs)
    # VULNERABILITY-32: Stored XSS — user-supplied HTML stored without sanitization
    # Body and title written directly to DB and later rendered as raw HTML
    sql = <<~SQL
      INSERT INTO posts (title, body, author_id, tags, published)
      VALUES ('#{attrs[:title]}', '#{attrs[:body]}', #{attrs[:author_id]}, '#{attrs[:tags]}', #{attrs[:published] ? 1 : 0})
    SQL
    Database.execute(sql)
  end

  def self.update(id, attrs)
    # VULNERABILITY-33: SQL injection in UPDATE — no parameterization
    sql = "UPDATE posts SET title = '#{attrs[:title]}', body = '#{attrs[:body]}' WHERE id = #{id}"
    Database.execute(sql)
  end

  # VULNERABILITY-34: SQL injection in ORDER BY / pagination
  def self.paginate(page, per_page, sort_column)
    offset = (page.to_i - 1) * per_page.to_i
    sql = "SELECT * FROM posts ORDER BY #{sort_column} LIMIT #{per_page} OFFSET #{offset}"
    Database.execute(sql)
  end
end
