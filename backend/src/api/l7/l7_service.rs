use sqlx::{Error, PgPool};

use super::l7_dto::{HeaderMatchMode, HttpMessage, HttpMessageFull};
use super::l7_repository::L7Repository;

pub struct L7Service {
    repository: L7Repository,
}

impl L7Service {
    pub fn new_from_pgpool(pgpool: PgPool) -> Self {
        Self {
            repository: L7Repository::new(pgpool),
        }
    }

    pub async fn http_excerpts(
        &self,
        ids: &[i64],
    ) -> Result<Vec<crate::api::l7::l7_dto::HttpExcerptRow>, sqlx::Error> {
        self.repository.http_excerpts(ids).await
    }

    pub async fn grpc_bodies(
        &self,
        ids: &[i64],
    ) -> Result<Vec<(i64, Option<String>)>, sqlx::Error> {
        self.repository.grpc_bodies(ids).await
    }

    pub async fn get_messages_by_stream(&self, stream_id: i64) -> Result<Vec<HttpMessage>, Error> {
        self.repository.get_messages_by_stream(stream_id).await
    }

    pub async fn get_message_full(&self, message_id: i64) -> Result<HttpMessageFull, Error> {
        let message = self.repository.get_message_by_id(message_id).await?;
        let headers = self.repository.get_headers_by_message(message_id).await?;
        Ok(HttpMessageFull { message, headers })
    }

    pub async fn get_headers(&self, message_id: i64) -> Result<serde_json::Value, Error> {
        self.repository.get_headers_by_message(message_id).await
    }

    pub async fn search_by_headers(
        &self,
        filters: &[(String, Option<String>)],
        limit: i64,
        service_id: Option<i64>,
        agent_id: Option<&str>,
        match_mode: HeaderMatchMode,
    ) -> Result<Vec<i64>, Error> {
        self.repository
            .search_streams_by_headers(filters, limit, service_id, agent_id, match_mode)
            .await
    }

    pub async fn get_grpc_messages(
        &self,
        stream_id: i64,
    ) -> Result<Vec<super::l7_dto::GrpcMessage>, Error> {
        self.repository.get_grpc_messages_by_stream(stream_id).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn search_http_messages(
        &self,
        header: Option<&str>,
        path: Option<&str>,
        status: Option<i16>,
        status_class: Option<i16>,
        service_name: Option<&str>,
        start: i64,
        end: i64,
        limit: i64,
    ) -> Result<(Vec<super::l7_dto::HttpMessageHit>, i64), Error> {
        self.repository
            .search_http_messages(
                header,
                path,
                status,
                status_class,
                service_name,
                start,
                end,
                limit,
            )
            .await
    }

    pub async fn search_grpc_messages(
        &self,
        method: Option<&str>,
        message: Option<&str>,
        service_name: Option<&str>,
        start: i64,
        end: i64,
        limit: i64,
    ) -> Result<(Vec<super::l7_dto::GrpcMessageHit>, i64), Error> {
        self.repository
            .search_grpc_messages(method, message, service_name, start, end, limit)
            .await
    }
}
