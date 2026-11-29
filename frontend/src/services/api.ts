import axios from 'axios';
import type {
  FindingAssessment,
  GroundTruthEvaluationResponse,
  HealthStatus,
  IncidentReportRequest,
  LogEntriesResponse,
  ReportReadinessResponse,
  SecurityFinding,
  UploadResponse,
} from '../types';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8001/api/v1';

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  timeout: 45000,
});

apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const message =
      error.response?.data?.detail ||
      error.message ||
      'Unable to connect to analysis engine';
    return Promise.reject(new Error(message));
  }
);

export const apiService = {
  async getHealth(signal?: AbortSignal, timeoutMs?: number): Promise<HealthStatus> {
    const res = await apiClient.get<HealthStatus>('/health', {
      signal,
      timeout: timeoutMs ?? 15000,
    });
    return res.data;
  },

  async uploadLog(file: File): Promise<UploadResponse> {
    const formData = new FormData();
    formData.append('file', file);
    const res = await apiClient.post<UploadResponse>('/logs/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return res.data;
  },

  async getAnalysis(analysisId: string): Promise<UploadResponse> {
    const res = await apiClient.get<UploadResponse>(`/logs/${analysisId}`);
    return res.data;
  },

  async getLogEntries(
    analysisId: string,
    params: {
      page?: number;
      page_size?: number;
      severity?: string;
      is_parsed?: boolean;
      search?: string;
      line_number?: number;
    }
  ): Promise<LogEntriesResponse> {
    const queryParams: Record<string, any> = {};
    if (params.page) queryParams.page = params.page;
    if (params.page_size) queryParams.page_size = params.page_size;
    if (params.severity && params.severity !== 'ALL') queryParams.severity = params.severity;
    if (params.is_parsed !== undefined) queryParams.is_parsed = params.is_parsed;
    if (params.search) queryParams.search = params.search;
    if (params.line_number) queryParams.line_number = params.line_number;

    const res = await apiClient.get<LogEntriesResponse>(`/logs/${analysisId}/entries`, {
      params: queryParams,
    });
    return res.data;
  },

  async getFindings(analysisId: string): Promise<SecurityFinding[]> {
    const res = await apiClient.get<SecurityFinding[]>(`/logs/${analysisId}/findings`);
    return res.data;
  },

  getExportUrl(analysisId: string, format: 'csv' | 'json', severity?: string, search?: string): string {
    const params = new URLSearchParams();
    params.set('format', format);
    if (severity && severity !== 'ALL') params.set('severity', severity);
    if (search) params.set('search', search);
    return `${API_BASE_URL}/logs/${analysisId}/export?${params.toString()}`;
  },

  async getReportReadiness(analysisId: string): Promise<ReportReadinessResponse> {
    const res = await apiClient.get<ReportReadinessResponse>(`/logs/${analysisId}/report/readiness`);
    return res.data;
  },

  async getFindingAssessment(analysisId: string, ruleId: string): Promise<FindingAssessment> {
    const res = await apiClient.get<FindingAssessment>(`/logs/${analysisId}/findings/${ruleId}/assessment`);
    return res.data;
  },

  async recordFindingAssessment(
    analysisId: string,
    ruleId: string,
    assessment: Partial<FindingAssessment>
  ): Promise<FindingAssessment> {
    const res = await apiClient.post<FindingAssessment>(
      `/logs/${analysisId}/findings/${ruleId}/assessment`,
      assessment
    );
    return res.data;
  },

  async generateIncidentReport(analysisId: string, request: IncidentReportRequest): Promise<Blob> {
    const res = await apiClient.post(`/logs/${analysisId}/report/pdf`, request, {
      responseType: 'blob',
    });
    return res.data;
  },

  getIncidentPdfUrl(analysisId: string, params?: { report_mode?: string; rule_id?: string; analyst_name?: string }): string {
    const query = new URLSearchParams();
    if (params?.report_mode) query.set('report_mode', params.report_mode);
    if (params?.rule_id) query.set('rule_id', params.rule_id);
    if (params?.analyst_name) query.set('analyst_name', params.analyst_name);
    return `${API_BASE_URL}/logs/${analysisId}/report/pdf?${query.toString()}`;
  },

  async getGroundTruthEvaluation(): Promise<GroundTruthEvaluationResponse> {
    const res = await apiClient.get<GroundTruthEvaluationResponse>('/logs/evaluation/ground-truth');
    return res.data;
  },
};

