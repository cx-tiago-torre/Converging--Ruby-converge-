require 'digest'
require 'sqlite3'

class Database
  DB_PATH = File.join(__dir__, '../../db/converge_development.sqlite3')

  def self.connection
    @connection ||= SQLite3::Database.new(DB_PATH)
  end

  def self.execute(query, *params)
    connection.execute(query, *params)
  end
end
