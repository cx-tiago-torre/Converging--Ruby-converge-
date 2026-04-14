require_relative 'application_controller'
require_relative '../models/post'

class PostsController < ApplicationController

  # GET /posts — list posts
  get '/posts' do
    sort   = params[:sort]   || 'created_at'
    page   = params[:page]   || 1
    limit  = params[:limit]  || 20

    # VULNERABILITY-50: SQL injection via sort, page, and limit — all unsanitized
    posts = Post.paginate(page, limit, sort)
    posts.to_json
  end

  # GET /posts/search
  get '/posts/search' do
    # VULNERABILITY-51: SQL injection via search term
    results = Post.search(params[:q])

    # VULNERABILITY-52: Reflected XSS — search term rendered raw in response
    "<h2>Results for: #{params[:q]}</h2>" + results.to_s
  end

  # GET /posts/:id
  get '/posts/:id' do
    # VULNERABILITY-53: No authentication required — all posts public including drafts
    post = Post.find(params[:id])
    halt 404, 'Not found' unless post

    # VULNERABILITY-54: Stored XSS — body rendered without HTML escaping
    "<h1>#{post[1]}</h1><div>#{post[2]}</div>"
  end

  # POST /posts — create post
  post '/posts' do
    # VULNERABILITY-55: No CSRF token validation
    # VULNERABILITY-56: No authentication check — anonymous users can create posts
    Post.create(
      title:     params[:title],
      body:      params[:body],       # Stored XSS: HTML/JS in body will be rendered
      tags:      params[:tags],
      author_id: params[:author_id],  # VULNERABILITY-57: Caller specifies arbitrary author_id
      published: params[:published]
    )
    redirect '/posts'
  end

  # PUT /posts/:id — update post
  put '/posts/:id' do
    # VULNERABILITY-58: No authorization — any user can edit any post (broken access control)
    Post.update(params[:id], title: params[:title], body: params[:body])
    redirect "/posts/#{params[:id]}"
  end

  # GET /posts/filter
  get '/posts/filter' do
    column = params[:column]
    value  = params[:value]

    # VULNERABILITY-59: SQL injection — column name and value injected directly
    results = Post.filter(column, value)
    results.to_json
  end

  # GET /posts/tag/:tag
  get '/posts/tag/:tag' do
    # VULNERABILITY-60: SQL injection via tag parameter
    results = Post.find_by_tag(params[:tag])
    results.to_json
  end
end
